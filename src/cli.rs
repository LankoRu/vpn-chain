//! CLI vpn-chain: подкоманды управления состоянием и применения конфига.
//!
//! Команды работают поверх готового ядра: [`crate::state`] — модель состояния,
//! [`crate::parsers`] — разбор ссылок и конфигов, [`crate::render`] — рендер
//! xray-конфига, [`crate::apply`] — конвейер применения (рендер → temp →
//! валидация → атомарная замена → рестарт).
//!
//! Файловые операции (загрузка/сохранение `state.json`) и порты валидации
//! (валидатор конфига, рестартер сервиса) вынесены наружу, чтобы тесты работали
//! на временном состоянии и с mock-объектами.

use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::apply::{apply, ApplyOutcome, ConfigValidator, ServiceRestarter};
use crate::awg_apply::{apply_awg, release_awg, setup_awg_interface, CommandRunner};
use crate::lists::{UpdatePaths, UreqFetcher};
use crate::parsers::{parse_awg_conf, parse_vless, parse_vpn_link, VlessPath, MAX_VPN_LINK};
use crate::render::Lists;
use crate::state::{
    DefaultRoute, Entrance, Exit, ForceMode, Panel, Probes, RealityInbound, State, FWMARK_BASE,
};

/// Управление цепочкой прокси vpn-chain.
#[derive(Debug, Parser)]
#[command(name = "vpn-chain", version, about)]
pub struct Cli {
    /// Путь к файлу состояния `state.json`.
    #[arg(long, global = true, default_value = "state.json")]
    pub state: PathBuf,
    #[command(subcommand)]
    pub command: Command,
}

/// Подкоманды vpn-chain.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Создать начальный state.json.
    Init {
        /// Домен входа (он же serverName Reality self-steal).
        #[arg(long)]
        domain: String,
        /// Приватный ключ Reality-входа.
        #[arg(long)]
        private_key: String,
        /// Локальный сайт-прикрытие для Reality self-steal.
        #[arg(long, default_value = "127.0.0.1:8443")]
        dest: String,
        /// IP RU-егресса; в v1 не задан — используется адрес входа.
        #[arg(long)]
        ru_egress_ip: Option<IpAddr>,
        /// Перезаписать существующий файл состояния.
        #[arg(long)]
        force: bool,
    },
    /// Отрендерить xray-конфиг из состояния и применить его.
    Render {
        /// Путь целевого xray-конфига.
        #[arg(long)]
        config: PathBuf,
        /// Имя systemd-юнита для рестарта.
        #[arg(long)]
        unit: String,
        /// Путь к бинарю xray для `xray run -test`.
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
        /// Файл со списками доменов и подсетей (JSON).
        #[arg(long)]
        lists: Option<PathBuf>,
    },
    /// Обновить списки и geodata, перерендерить и применить конфиг.
    Update {
        /// Куда записать `lists.json` (рядом — `meta.json`).
        #[arg(long, default_value = "lists.json")]
        lists_path: PathBuf,
        /// Каталог ассетов xray для geosite.dat/geoip.dat.
        #[arg(long, default_value = "assets/xray")]
        assets_dir: PathBuf,
        /// Путь целевого xray-конфига.
        #[arg(long)]
        config: PathBuf,
        /// Имя systemd-юнита для рестарта.
        #[arg(long)]
        unit: String,
        /// Путь к бинарю xray для `xray run -test`.
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
    },
    /// Операции с выходами.
    Exit {
        #[command(subcommand)]
        command: ExitCommand,
    },
    /// Провижининг выхода: chain-инбаунды, AWG-пир, nginx, применение.
    Provision {
        #[command(subcommand)]
        command: ProvisionCommand,
    },
    /// Операции с AWG-интерфейсами (userspace amneziawg-go).
    Awg {
        #[command(subcommand)]
        command: AwgCommand,
    },
    /// Восстановитель выходов: диагностика, лестница ротации, карантин (M7).
    Recover {
        #[command(subcommand)]
        command: RecoverCommand,
    },
    /// Детерминированный перебор протоколов выходов (M6.5).
    Fallback {
        #[command(subcommand)]
        command: FallbackCommand,
    },
    /// Управляющая панель входа: каналы и подключения (M9).
    Panel {
        #[command(subcommand)]
        command: PanelCommand,
    },
    /// Настроить уже поднятый AWG-интерфейс (вызывается юнитом
    /// `vpn-chain-awg@` как ExecStartPost после `amneziawg-go -f %i`).
    AwgSetup {
        /// Имя интерфейса: `awg-in` (вход) или `awg-<выход>`.
        iface: String,
    },
}

/// Операции провижининга выхода.
#[derive(Debug, Subcommand)]
pub enum ProvisionCommand {
    /// Провести провижининг и напечатать реквизиты для `exit add`.
    Exit {
        /// SSH-хост выхода (user@host или host из ~/.ssh/config).
        #[arg(long)]
        host: String,
        /// Имя выхода для команды `exit add`.
        #[arg(long, default_value = "exit")]
        name: String,
        /// fwmark выхода (>= 0x100).
        #[arg(long, default_value_t = 256)]
        fwmark: u32,
    },
    /// Показать состояние chain-инбаундов/пира/SNI-карты (без изменений).
    Status {
        /// SSH-хост выхода (user@host или host из ~/.ssh/config).
        #[arg(long)]
        host: String,
    },
}

/// Подкоманды восстановителя.
#[derive(Debug, Subcommand)]
pub enum RecoverCommand {
    /// Демон: цикл диагностики и детерминированной ротации.
    Run {
        /// Интервал циклов (по умолчанию 60s).
        #[arg(long, default_value = "60s")]
        interval: String,
        /// Один цикл и выход.
        #[arg(long)]
        once: bool,
        /// Только диагноз и план; никаких изменений.
        #[arg(long)]
        dry_run: bool,
        /// Целевой xray-конфиг для перерендера после шага.
        #[arg(long, default_value = "/etc/vpn-chain/xray.json")]
        config: PathBuf,
        /// Юнит для рестарта после перерендера.
        #[arg(long, default_value = "vpn-chain-xray.service")]
        unit: String,
        /// Бинарь xray (валидация и api bo).
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
        /// Файл списков для рендера.
        #[arg(long)]
        lists: Option<PathBuf>,
    },
    /// Состояние recover.json.
    Status,
    /// Пауза: демон переживает цикл, но ничего не делает.
    Pause,
    /// Снять паузу.
    Resume,
}

/// Подкоманды контроллера перебора.
#[derive(Debug, Subcommand)]
pub enum FallbackCommand {
    /// Крутить цикл проб и переключений (для systemd-юнита).
    Run {
        /// Один цикл и выход (проверка/отладка).
        #[arg(long)]
        once: bool,
        /// Бинарь xray для `xray api bo`.
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
        /// Адрес API xray.
        #[arg(long, default_value = "127.0.0.1:10085")]
        api: String,
        /// Куда писать снимок состояния для панели; пусто — не писать.
        #[arg(long, default_value = "/run/vpn-chain/fallback-status.json")]
        status_file: PathBuf,
    },
}

/// Операции с AWG-интерфейсами.
#[derive(Debug, Subcommand)]
pub enum AwgCommand {
    /// Поднять AWG-вход и выходы с AWG-путём (идемпотентно).
    Apply,
    /// Снять AWG-интерфейсы; без `--name` — все вместе со входом.
    Release {
        /// Имя выхода (`awg-in` — только вход, выходы не трогаются); по
        /// умолчанию снимаются все выходы и вход.
        #[arg(long)]
        name: Option<String>,
    },
    /// Выпустить подключение к входу по AmneziaWG 3.1 для пользователя:
    /// готовый конфиг для импорта в приложение (или параметры входа, если
    /// ключи сгенерированы на клиенте).
    Client {
        /// Имя пользователя из состояния.
        user: String,
        /// Публичный ключ клиента (base64): состояние получает его, а на экран
        /// выводятся только параметры входа — без секретов.
        #[arg(long)]
        public_key: Option<String>,
        /// Приватный ключ клиента (base64); по умолчанию генерируется новый
        /// вместе с публичным.
        #[arg(long)]
        private_key: Option<String>,
        /// DNS туннеля клиента.
        #[arg(long, default_value = "77.88.8.8")]
        dns: std::net::IpAddr,
        /// AllowedIPs клиента (по умолчанию весь трафик в туннель: разделение
        /// RU/заблокированное делает роутинг на входе).
        #[arg(long, default_value = "0.0.0.0/0")]
        allowed_ips: String,
        /// PersistentKeepalive, сек.
        #[arg(long, default_value_t = 25)]
        keepalive: u16,
        /// Куда записать конфиг (права 0600); по умолчанию — печать в stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Операции с выходами.
#[derive(Debug, Subcommand)]
pub enum ExitCommand {
    /// Добавить выход.
    Add {
        /// Короткое имя выхода, например `se`.
        name: String,
        /// fwmark выхода; по умолчанию — следующий свободный от 0x100.
        #[arg(long)]
        fwmark: Option<u32>,
        /// Принудительный протокол вместо перебора.
        #[arg(long, value_enum, default_value_t = ForceArg::Auto)]
        force: ForceArg,
        /// Ссылки `vless://` (Reality и/или XHTTP); можно указать несколько.
        #[arg(long)]
        vless: Vec<String>,
        /// Ссылка vpn://, `-` для чтения ссылки из stdin или путь к .conf AmneziaWG.
        #[arg(long)]
        awg: Option<String>,
    },
    /// Удалить выход.
    Remove { name: String },
    /// Показать список выходов.
    List,
    /// Показать выход.
    Show { name: String },
    /// Закрепить выход за протоколом (или снять закрепление) без перезапуска
    /// xray: live-override балансировщика + запись в состояние.
    Force {
        /// Имя выхода.
        name: String,
        /// Режим: auto | reality | xhttp | awg.
        #[arg(value_enum)]
        force: ForceArg,
    },
}

/// Подкоманды управляющей панели (M9).
#[derive(Debug, Subcommand)]
pub enum PanelCommand {
    /// Запустить HTTP-сервер панели (для systemd-юнита).
    Serve {
        /// Адрес прослушивания; только loopback, если не задан
        /// `--allow-non-loopback`.
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        /// Бинарь xray для `xray api`.
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
        /// Адрес API xray.
        #[arg(long, default_value = "127.0.0.1:10085")]
        api: String,
        /// Разрешить слушать непубличный адрес (исключение, не для сервера).
        #[arg(long)]
        allow_non_loopback: bool,
        /// Списки доменов/подсетей: нужны, чтобы перерендерить routing при
        /// изменении пинов из панели (`xray api adrules`, без рестарта xray).
        #[arg(long, default_value = "/etc/vpn-chain/lists.json")]
        lists: PathBuf,
    },
    /// Напечатать снимок панели в JSON (скрипты, отладка, приёмка).
    Snapshot {
        /// Бинарь xray для `xray api`.
        #[arg(long, default_value = "xray")]
        xray: PathBuf,
        /// Адрес API xray.
        #[arg(long, default_value = "127.0.0.1:10085")]
        api: String,
    },
}

/// Режим выбора протокола выхода в CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ForceArg {
    /// Перебор всех доступных путей.
    Auto,
    /// Только VLESS+Reality.
    Reality,
    /// Только VLESS+XHTTP.
    Xhttp,
    /// Только AmneziaWG.
    Awg,
}

impl From<ForceArg> for ForceMode {
    fn from(value: ForceArg) -> Self {
        match value {
            ForceArg::Auto => ForceMode::Auto,
            ForceArg::Reality => ForceMode::Reality,
            ForceArg::Xhttp => ForceMode::Xhttp,
            ForceArg::Awg => ForceMode::Awg,
        }
    }
}

/// Фабрика валидатора конфига: позволяет подменить проверку в тестах.
pub trait ValidatorProvider {
    /// Создаёт валидатор для указанного бинаря xray.
    fn validator(&self, binary: &Path) -> Box<dyn ConfigValidator>;
}

/// Фабрика рестартера сервиса: позволяет подменить рестарт в тестах.
pub trait RestarterProvider {
    /// Создаёт рестартер для указанного systemd-юнита.
    fn restarter(&self, unit: &str) -> Box<dyn ServiceRestarter>;
}

/// Боевая фабрика: `xray run -test`.
#[derive(Debug, Clone, Copy)]
pub struct SystemValidatorProvider;

impl ValidatorProvider for SystemValidatorProvider {
    fn validator(&self, binary: &Path) -> Box<dyn ConfigValidator> {
        Box::new(crate::apply::XrayTestValidator {
            binary: binary.to_path_buf(),
        })
    }
}

/// Боевая фабрика: `systemctl restart <unit>`.
#[derive(Debug, Clone, Copy)]
pub struct SystemRestarterProvider;

impl RestarterProvider for SystemRestarterProvider {
    fn restarter(&self, unit: &str) -> Box<dyn ServiceRestarter> {
        Box::new(crate::apply::SystemctlRestarter {
            unit: unit.to_string(),
        })
    }
}

/// Выполняет разобранную команду CLI с системным раннером команд.
///
/// Фабрики валидатора и рестартера передаются снаружи: боевые — из `main`,
/// mock-объекты — из тестов.
pub fn run(
    cli: Cli,
    validators: &dyn ValidatorProvider,
    restarters: &dyn RestarterProvider,
) -> Result<()> {
    run_with_runner(
        cli,
        validators,
        restarters,
        &crate::awg_apply::SystemCommandRunner,
    )
}

/// Выполняет разобранную команду CLI с заданным раннером системных команд:
/// тесты подставляют mock и проверяют последовательность без реальных
/// интерфейсов.
pub fn run_with_runner(
    cli: Cli,
    validators: &dyn ValidatorProvider,
    restarters: &dyn RestarterProvider,
    runner: &dyn CommandRunner,
) -> Result<()> {
    let state_path = cli.state.clone();
    match cli.command {
        Command::Init {
            domain,
            private_key,
            dest,
            ru_egress_ip,
            force,
        } => cmd_init(&state_path, domain, private_key, dest, ru_egress_ip, force),
        Command::Render {
            config,
            unit,
            xray,
            lists,
        } => cmd_render(
            &state_path,
            &config,
            &unit,
            &xray,
            lists.as_deref(),
            validators,
            restarters,
        ),
        Command::Update {
            lists_path,
            assets_dir,
            config,
            unit,
            xray,
        } => cmd_update(
            UpdateCommand {
                state_path: &state_path,
                lists_path: &lists_path,
                assets_dir: &assets_dir,
                config: &config,
                unit: &unit,
                xray: &xray,
            },
            validators,
            restarters,
        ),
        Command::Exit { command } => cmd_exit(&state_path, command),
        Command::Panel { command } => cmd_panel(&state_path, command),
        Command::Provision { command } => cmd_provision(command, runner),
        Command::Awg { command } => cmd_awg(&state_path, command, runner),
        Command::AwgSetup { iface } => cmd_awg_setup(&state_path, &iface, runner),
        Command::Fallback { command } => cmd_fallback(&state_path, command),
        Command::Recover { command } => cmd_recover(&state_path, command, runner),
    }
}

fn cmd_init(
    state_path: &Path,
    domain: String,
    private_key: String,
    dest: String,
    ru_egress_ip: Option<IpAddr>,
    force: bool,
) -> Result<()> {
    if state_path.exists() && !force {
        bail!(
            "файл состояния `{}` уже существует (перезаписать: --force)",
            state_path.display()
        );
    }
    let state = State {
        entrance: Entrance {
            domain,
            reality: RealityInbound {
                private_key,
                // Xray требует непустой shortIds; пустая строка — допустимый
                // shortId по умолчанию (клиент подключается без sid).
                short_ids: vec![String::new()],
                dest,
            },
            awg: None,
            ru_egress_ip,
        },
        users: Vec::new(),
        exits: Vec::new(),
        pins: Vec::new(),
        custom_direct: Vec::new(),
        custom_blocked: Vec::new(),
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 5,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Balancer,
        panel: Panel::default(),
    };
    state
        .validate()
        .context("начальное состояние не прошло валидацию")?;
    save_state(state_path, &state)?;
    println!("состояние записано: {}", state_path.display());
    Ok(())
}

fn cmd_render(
    state_path: &Path,
    config: &Path,
    unit: &str,
    xray: &Path,
    lists_path: Option<&Path>,
    validators: &dyn ValidatorProvider,
    restarters: &dyn RestarterProvider,
) -> Result<()> {
    let state = load_state(state_path)?;
    let lists = load_lists(lists_path)?;
    let validator = validators.validator(xray);
    let restarter = restarters.restarter(unit);
    let outcome = apply(&state, &lists, config, &*validator, &*restarter)
        .with_context(|| format!("применение конфига `{}`", config.display()))?;
    println!(
        "{}",
        match outcome {
            ApplyOutcome::Applied => format!("конфиг применён: {}", config.display()),
            ApplyOutcome::Unchanged => format!("конфиг не изменился: {}", config.display()),
        }
    );
    Ok(())
}

/// Аргументы команды `update` (группировка, чтобы не разрастаться параметрами).
struct UpdateCommand<'a> {
    state_path: &'a Path,
    lists_path: &'a Path,
    assets_dir: &'a Path,
    config: &'a Path,
    unit: &'a str,
    xray: &'a Path,
}

fn cmd_update(
    command: UpdateCommand<'_>,
    validators: &dyn ValidatorProvider,
    restarters: &dyn RestarterProvider,
) -> Result<()> {
    let state = load_state(command.state_path)?;
    let validator = validators.validator(command.xray);
    let restarter = restarters.restarter(command.unit);
    let report = crate::lists::update(
        &UreqFetcher,
        &state,
        &UpdatePaths {
            lists_path: command.lists_path,
            assets_dir: command.assets_dir,
            config: command.config,
        },
        &*validator,
        &*restarter,
    )
    .with_context(|| format!("обновление списков `{}`", command.lists_path.display()))?;
    println!(
        "списки обновлены: {} (blocked {}/{}, ru {}/{}); источников {}",
        command.lists_path.display(),
        report.lists.blocked_domains.len(),
        report.lists.blocked_subnets.len(),
        report.lists.ru_domains.len(),
        report.lists.ru_subnets.len(),
        report.meta.sources.len(),
    );
    let geodata: Vec<String> = report
        .geodata
        .iter()
        .map(|asset| format!("{} ({} Б)", asset.name, asset.bytes))
        .collect();
    println!("geodata проверена: {}", geodata.join(", "));
    println!(
        "{}",
        match report.outcome {
            ApplyOutcome::Applied => format!("конфиг применён: {}", command.config.display()),
            ApplyOutcome::Unchanged => {
                format!("конфиг не изменился: {}", command.config.display())
            }
        }
    );
    Ok(())
}

fn cmd_exit(state_path: &Path, command: ExitCommand) -> Result<()> {
    match command {
        ExitCommand::Add {
            name,
            fwmark,
            force,
            vless,
            awg,
        } => {
            let mut state = load_state(state_path)?;
            let exit = build_exit(&name, fwmark, force, &vless, awg.as_deref(), &state)?;
            state
                .add_exit(exit)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            save_state(state_path, &state)?;
            println!("выход добавлен: {name}");
            Ok(())
        }
        ExitCommand::Remove { name } => {
            let mut state = load_state(state_path)?;
            let removed = state
                .remove_exit(&name)
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            save_state(state_path, &state)?;
            println!("выход удалён: {}", removed.name);
            Ok(())
        }
        ExitCommand::List => {
            let state = load_state(state_path)?;
            for exit in &state.exits {
                println!("{}\t{}\t{}", exit.name, exit.fwmark, describe_paths(exit));
            }
            Ok(())
        }
        ExitCommand::Show { name } => {
            let state = load_state(state_path)?;
            let exit = state
                .exits
                .iter()
                .find(|exit| exit.name == name)
                .ok_or_else(|| anyhow::anyhow!("выход `{name}` не найден"))?;
            let json = serde_json::to_string_pretty(exit)?;
            println!("{json}");
            Ok(())
        }
        ExitCommand::Force { name, force } => {
            // Тот же путь, что и у панели: live-override + запись состояния.
            let mut applier = crate::panel::server::ForceApplier {
                api: crate::panel::status::XrayCliApi {
                    runner: crate::awg_apply::SystemCommandRunner,
                    xray_bin: std::path::PathBuf::from("xray"),
                    server: "127.0.0.1:10085".to_string(),
                },
                state_path: state_path.to_path_buf(),
                lists_path: std::path::PathBuf::from("/etc/vpn-chain/lists.json"),
            };
            applier
                .apply(&name, ForceMode::from(force))
                .map_err(anyhow::Error::msg)?;
            println!("выход `{name}`: force = {:?}", ForceMode::from(force));
            Ok(())
        }
    }
}

/// Команда `recover`: демон-восстановитель (см. [`crate::recover`]).
fn cmd_recover(
    state_path: &Path,
    command: RecoverCommand,
    runner: &dyn CommandRunner,
) -> Result<()> {
    use crate::apply::{apply, SystemctlRestarter, XrayTestValidator};
    use crate::awg_apply::SystemCommandRunner;
    use crate::recover::{
        cycle, now_secs, pause_path, RecoverConfig, RecoverFile, SystemDiagnost, XuiRotator,
    };
    let dir = state_path.parent().unwrap_or(Path::new("."));
    let recover_path = dir.join("recover.json");
    match command {
        RecoverCommand::Pause => {
            fs::write(
                pause_path(state_path),
                format!(
                    "{}
",
                    now_secs()
                ),
            )
            .context("запись файла паузы")?;
            println!("восстановитель на паузе");
            Ok(())
        }
        RecoverCommand::Resume => {
            match fs::remove_file(pause_path(state_path)) {
                Ok(()) => println!("пауза снята"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    println!("пауза и не была установлена")
                }
                Err(e) => return Err(e).context("снятие паузы"),
            }
            Ok(())
        }
        RecoverCommand::Status => {
            let file = RecoverFile::load(&recover_path).map_err(anyhow::Error::msg)?;
            if file.exits.is_empty() {
                println!("recover.json пуст (демон ещё не крутился)");
            }
            for (exit, e) in &file.exits {
                println!(
                    "{exit}\t{:?}\tшагов/сутки:{}\t{}",
                    e.state,
                    e.steps_today,
                    e.last_diag.clone().unwrap_or_default()
                );
            }
            Ok(())
        }
        RecoverCommand::Run {
            interval,
            once,
            dry_run,
            config,
            unit,
            xray,
            lists,
        } => {
            let period = crate::fallback::parse_probe_interval(&interval)
                .context("некорректный --interval")?;
            loop {
                let state = load_state(state_path)?;
                let mut file = RecoverFile::load(&recover_path).map_err(anyhow::Error::msg)?;
                if pause_path(state_path).exists() {
                    println!("пауза: цикл пропущен");
                } else {
                    let timeout = crate::fallback::parse_probe_interval(&state.probes.timeout)
                        .unwrap_or(std::time::Duration::from_secs(10));
                    let plan =
                        crate::render::probe_plan(&state).map_err(|e| anyhow::anyhow!("{e}"))?;
                    let mut diag = SystemDiagnost {
                        runner,
                        probe: crate::fallback::SocksHttpGetProbe {
                            url: "http://speed.cloudflare.com/__down?bytes=65536".to_string(),
                            timeout,
                            min_body_bytes: 60_000,
                        },
                        small_probe: crate::fallback::SocksHttpGetProbe {
                            url: "http://speed.cloudflare.com/__down?bytes=512".to_string(),
                            timeout,
                            min_body_bytes: 300,
                        },
                        ssh_hosts: file.ssh_hosts.clone(),
                        public_urls: file.public_urls.clone(),
                        ssh_timeout: std::time::Duration::from_secs(6),
                        all_paths: plan
                            .iter()
                            .map(|p| (p.exit.clone(), p.kind, p.socks_port))
                            .collect(),
                    };
                    let ssh_hosts_map = file.ssh_hosts.clone();
                    let mut rotator_for = |name: &str| -> Option<Box<dyn crate::recover::Rotator>> {
                        let host = ssh_hosts_map.get(name).cloned()?;
                        let creds =
                            crate::provision::detect_creds(&SystemCommandRunner, &host).ok()?;
                        Some(Box::new(XuiRotator {
                            runner: Box::new(SystemCommandRunner),
                            creds,
                        }))
                    };
                    let notify_cfg = file.notify.clone();
                    let probe_for_notify = crate::fallback::SocksHttpGetProbe {
                        url: "http://speed.cloudflare.com/__down?bytes=512".to_string(),
                        timeout,
                        min_body_bytes: 1,
                    };
                    let mut notify = |text: &str| {
                        let Some(cfg) = &notify_cfg else { return };
                        use crate::fallback::PathProbe;
                        let port = plan
                            .iter()
                            .find(|p| probe_for_notify.alive(p.socks_port))
                            .map(|p| p.socks_port);
                        if let Err(e) = crate::recover::send_telegram(runner, cfg, port, text) {
                            eprintln!("notify: {e}");
                        }
                    };
                    let validator = XrayTestValidator {
                        binary: xray.clone(),
                    };
                    let restarter = SystemctlRestarter { unit: unit.clone() };
                    let lists_path = lists.clone();
                    let mut persist = |st: &mut State| -> Result<(), String> {
                        save_state(state_path, st).map_err(|e| e.to_string())?;
                        let lists = load_lists(lists_path.as_deref()).map_err(|e| e.to_string())?;
                        apply(st, &lists, &config, &validator, &restarter)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    };
                    let out = cycle(
                        &state,
                        &mut file,
                        &RecoverConfig::default(),
                        &mut diag,
                        &mut rotator_for,
                        &mut persist,
                        &mut notify,
                        dry_run,
                        now_secs(),
                    );
                    for action in &out.actions {
                        println!("{}: {}", action.exit, action.summary);
                    }
                    if let Err(e) = file.save(&recover_path) {
                        eprintln!("recover.json: {e}");
                    }
                }
                if once {
                    return Ok(());
                }
                std::thread::sleep(period);
            }
        }
    }
}

/// Команда `fallback`: контроллер перебора (см. [`crate::fallback`]).
fn cmd_fallback(state_path: &Path, command: FallbackCommand) -> Result<()> {
    use crate::fallback::{
        parse_probe_interval, write_snapshot, FallbackConfig, FallbackController,
        SocksHttpGetProbe, XrayBalancerOverride,
    };
    let FallbackCommand::Run {
        once,
        xray,
        api,
        status_file,
    } = command;
    let state = load_state(state_path)?;
    let interval = parse_probe_interval(&state.probes.interval)
        .context("некорректный probes.interval в состоянии")?;
    let timeout =
        parse_probe_interval(&state.probes.timeout).unwrap_or(std::time::Duration::from_secs(10));
    let probe = SocksHttpGetProbe {
        url: "http://speed.cloudflare.com/__down?bytes=65536".to_string(),
        timeout,
        min_body_bytes: 60_000,
    };
    let mut override_api = XrayBalancerOverride {
        runner: crate::awg_apply::SystemCommandRunner,
        xray_bin: xray,
        server: api,
    };
    let mut controller =
        FallbackController::new(&state, FallbackConfig::default()).map_err(anyhow::Error::msg)?;
    loop {
        // Смена force из панели/CLI происходит без перерендера конфига —
        // перечитываем состояние и подтягиваем режимы в контроллер.
        if let Ok(fresh) = load_state(state_path) {
            if let Err(e) = controller.sync_state(&fresh) {
                eprintln!("fallback: состояние изменилось схемы проб: {e}");
            }
        }
        let events = controller.tick(&probe, &mut override_api);
        for event in events {
            eprintln!(
                "fallback: {}: {} -> {} ({})",
                event.balancer,
                event.from.unwrap_or_else(|| "default".to_string()),
                event.to.unwrap_or_else(|| "fallback-конфига".to_string()),
                event.reason
            );
        }
        if !status_file.as_os_str().is_empty() {
            let snapshot = controller.snapshot(std::time::SystemTime::now());
            if let Err(e) = write_snapshot(&status_file, &snapshot) {
                eprintln!("fallback: {e}");
            }
        }
        if controller.reconcile_due(std::time::Instant::now()) {
            controller.reassert(&mut override_api);
        }
        if once {
            for (balancer, tag) in controller.selections() {
                println!(
                    "{balancer}\t{}",
                    tag.unwrap_or_else(|| "default".to_string())
                );
            }
            return Ok(());
        }
        std::thread::sleep(interval);
    }
}

/// Команды панели (M9): сервер наблюдения и одноразовый снимок в JSON.
fn cmd_panel(state_path: &Path, command: PanelCommand) -> Result<()> {
    match command {
        PanelCommand::Serve {
            bind,
            xray,
            api,
            allow_non_loopback,
            lists,
        } => crate::panel::serve(&crate::panel::PanelOptions {
            state_path: state_path.to_path_buf(),
            bind,
            xray_bin: xray,
            api,
            allow_non_loopback,
            lists_path: lists,
        }),
        PanelCommand::Snapshot { xray, api } => {
            let state = load_state(state_path)?;
            let offset =
                crate::panel::status::local_offset_secs(&crate::awg_apply::SystemCommandRunner);
            let mut api = crate::panel::status::XrayCliApi {
                runner: crate::awg_apply::SystemCommandRunner,
                xray_bin: xray,
                server: api,
            };
            let status = crate::panel::status::collect(
                &state,
                &mut api,
                crate::panel::accesslog::now_ms(),
                offset,
            );
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
    }
}

/// Команды `awg`: подъём и снятие AWG-интерфейсов поверх движка
/// [`crate::awg_apply`]. Ошибки движка — с контекстом команды.
fn cmd_awg(state_path: &Path, command: AwgCommand, runner: &dyn CommandRunner) -> Result<()> {
    let state = load_state(state_path)?;
    match command {
        AwgCommand::Apply => {
            apply_awg(&state, runner).context("применение AWG-интерфейсов")?;
            println!("AWG-интерфейсы применены");
        }
        AwgCommand::Release { name } => {
            release_awg(&state, name.as_deref(), runner).context("снятие AWG-интерфейсов")?;
            match name.as_deref() {
                Some(crate::awg_apply::ENTRANCE_IFACE) | Some("in") => {
                    println!("AWG-вход снят, выходы не тронуты")
                }
                Some(name) => println!("AWG-интерфейс выхода `{name}` снят"),
                None => println!("AWG-интерфейсы сняты"),
            }
        }
        AwgCommand::Client {
            user,
            public_key,
            private_key,
            dns,
            allowed_ips,
            keepalive,
            out,
        } => cmd_awg_client(
            state_path,
            state,
            AwgClientArgs {
                user,
                public_key,
                private_key,
                dns,
                allowed_ips,
                keepalive,
                out,
            },
        )?,
    }
    Ok(())
}

/// Аргументы `awg client` (группировка, чтобы не разрастаться параметрами).
struct AwgClientArgs {
    user: String,
    public_key: Option<String>,
    private_key: Option<String>,
    dns: std::net::IpAddr,
    allowed_ips: String,
    keepalive: u16,
    out: Option<PathBuf>,
}

/// Выпуск подключения к входу по AmneziaWG 3.1.
///
/// Два режима ключей:
/// * по умолчанию сервер генерирует пару, кладёт публичный ключ в состояние и
///   печатает готовый конфиг (приватный ключ клиента — только в выводе/файле,
///   в `state.json` его нет);
/// * с `--public-key` клиент принёс свой публичный ключ: состояние получает его,
///   а на экран выводятся параметры входа без секретов.
///
/// Смена ключа отзывает ранее выданный конфиг, поэтому следующим шагом нужен
/// `awg apply` (или рестарт `vpn-chain-awg@awg-in.service`).
fn cmd_awg_client(state_path: &Path, mut state: State, args: AwgClientArgs) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if state.entrance.awg.is_none() {
        anyhow::bail!(
            "параметры AWG-входа не заданы (entrance.awg): подключение по AmneziaWG              невозможен — сначала задайте ключ, порт, подсеть и обфускацию"
        );
    }
    if !state.users.iter().any(|found| found.name == args.user) {
        anyhow::bail!(
            "пользователь `{}` не найден; есть: {}",
            args.user,
            if state.users.is_empty() {
                "нет ни одного".to_string()
            } else {
                state
                    .users
                    .iter()
                    .map(|found| found.name.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        );
    }

    match args.public_key.as_deref() {
        // Ключи на стороне клиента: секреты с сервера не уходят.
        Some(raw) => {
            let public = crate::awg::normalize_key(raw)
                .map_err(|e| anyhow::anyhow!("публичный ключ клиента: {e}"))?;
            state
                .set_user_awg_identity(&args.user, &public, None)
                .map_err(|e| anyhow::anyhow!("смена AWG-identity: {e}"))?;
            save_state(state_path, &state)?;
            print!(
                "{}",
                crate::awg::entrance_client_params(&state, &args.user, args.dns)
                    .map_err(|e| anyhow::anyhow!("параметры входа: {e}"))?
            );
            println!(
                "(пользователь `{}`): введите их в приложении AmneziaWG.",
                args.user
            );
        }
        // Полный конфиг: пара генерируется на сервере.
        None => {
            let client_private = match args.private_key.as_deref() {
                Some(raw) => {
                    let trimmed = raw.trim().to_string();
                    crate::awg::normalize_key(&trimmed)
                        .map_err(|e| anyhow::anyhow!("приватный ключ клиента: {e}"))?;
                    trimmed
                }
                None => {
                    crate::awg::generate_awg_keypair()
                        .map_err(|e| anyhow::anyhow!("генерация пары ключей: {e}"))?
                        .0
                }
            };
            let client_public = crate::awg::x25519_public(&client_private)
                .map_err(|e| anyhow::anyhow!("вывод публичного ключа: {e}"))?;
            state
                .set_user_awg_identity(&args.user, &client_public, None)
                .map_err(|e| anyhow::anyhow!("смена AWG-identity: {e}"))?;
            let config = crate::awg::entrance_client_config(
                &state,
                &args.user,
                &client_private,
                args.dns,
                &args.allowed_ips,
                args.keepalive,
            )
            .map_err(|e| anyhow::anyhow!("клиентский конфиг: {e}"))?;
            save_state(state_path, &state)?;
            match args.out.as_deref() {
                Some(path) => {
                    let mut handle = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        // конфиг содержит приватный ключ клиента
                        .mode(0o600)
                        .open(path)
                        .with_context(|| format!("запись `{}`", path.display()))?;
                    handle
                        .write_all(config.as_bytes())
                        .with_context(|| format!("запись `{}`", path.display()))?;
                    println!("конфиг записан: {} (0600)", path.display());
                }
                None => print!("{config}"),
            }
        }
    }

    println!(
        "следующий шаг: переприменить вход — `vpn-chain --state {} awg apply` \
         (или `systemctl restart vpn-chain-awg@awg-in.service`)",
        state_path.display()
    );
    println!(
        "внимание: перевыпуск меняет AWG-identity пользователя `{}` — \
         ранее выданный конфиг перестанет работать",
        args.user
    );
    Ok(())
}

/// Команда `awg-setup <iface>`: настраивает интерфейс, уже поднятый
/// `amneziawg-go -f <iface>` (ExecStartPost юнита `vpn-chain-awg@`).
fn cmd_awg_setup(state_path: &Path, iface: &str, runner: &dyn CommandRunner) -> Result<()> {
    let state = load_state(state_path)?;
    setup_awg_interface(&state, iface, runner)
        .with_context(|| format!("настройка AWG-интерфейса `{iface}`"))?;
    println!("AWG-интерфейс настроен: {iface}");
    Ok(())
}

/// Собирает выход из ссылок и конфигов.
fn build_exit(
    name: &str,
    fwmark: Option<u32>,
    force: ForceArg,
    vless: &[String],
    awg: Option<&str>,
    state: &State,
) -> Result<Exit> {
    let mut reality = None;
    let mut xhttp = None;
    let mut awg_path = None;

    for link in vless {
        match parse_vless(link).context("разбор ссылки vless://")? {
            VlessPath::Reality(path) => {
                if reality.replace(path).is_some() {
                    bail!("для выхода `{name}` задано больше одной Reality-ссылки");
                }
            }
            VlessPath::Xhttp(path) => {
                if xhttp.replace(path).is_some() {
                    bail!("для выхода `{name}` задано больше одной XHTTP-ссылки");
                }
            }
        }
    }

    if let Some(source) = awg {
        awg_path = Some(parse_awg_source(source).context("разбор конфига AmneziaWG")?);
    }

    if reality.is_none() && xhttp.is_none() && awg_path.is_none() {
        bail!("для выхода `{name}` не задан ни один путь (--vless или --awg)");
    }

    Ok(Exit {
        name: name.to_string(),
        fwmark: fwmark.unwrap_or_else(|| next_fwmark(state)),
        force: force.into(),
        reality,
        xhttp,
        awg: awg_path,
        path_order: None,
    })
}

/// Разбирает AWG-путь из ссылки `vpn://` или из файла конфига.
fn parse_awg_source(source: &str) -> Result<crate::state::AwgPath> {
    let trimmed = source.trim();
    if trimmed == "-" {
        let mut link = String::new();
        io::stdin()
            .lock()
            .take((MAX_VPN_LINK + 1) as u64)
            .read_to_string(&mut link)
            .context("чтение ссылки vpn:// из stdin")?;
        return Ok(parse_vpn_link(&link)?);
    }
    // Схема проверяется по `://`, без побайтового среза: путь с не-ASCII
    // символами не должен ни паниковать, ни приниматься за ссылку.
    if trimmed
        .split_once("://")
        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("vpn"))
    {
        return Ok(parse_vpn_link(trimmed)?);
    }
    let text = fs::read_to_string(trimmed)
        .with_context(|| format!("чтение конфига AmneziaWG `{}`", trimmed))?;
    Ok(parse_awg_conf(&text)?)
}

/// Следующий свободный fwmark выхода (нумерация с 0x100).
fn next_fwmark(state: &State) -> u32 {
    state
        .exits
        .iter()
        .map(|exit| exit.fwmark)
        .filter(|mark| *mark >= FWMARK_BASE)
        .max()
        .map_or(FWMARK_BASE, |mark| mark + 1)
}

/// Краткое описание путей выхода для `exit list`.
fn describe_paths(exit: &Exit) -> String {
    let mut paths = Vec::new();
    if exit.reality.is_some() {
        paths.push("reality");
    }
    if exit.xhttp.is_some() {
        paths.push("xhttp");
    }
    if exit.awg.is_some() {
        paths.push("awg");
    }
    paths.join(",")
}

/// Читает состояние из файла.
pub fn load_state(path: &Path) -> Result<State> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("чтение состояния `{}`", path.display()))?;
    State::from_json(&text).with_context(|| format!("разбор состояния `{}`", path.display()))
}

/// Записывает состояние в файл атомарно: временный файл рядом с целевым (та же
/// ФС) и `rename`, как в конвейере применения. Частично записанный `state.json`
/// не остаётся даже при сбое. Каталог создаётся при необходимости.
pub fn save_state(path: &Path, state: &State) -> Result<()> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)
                .with_context(|| format!("создание каталога `{}`", dir.display()))?;
        }
    }
    let json = state.to_json().context("сериализация состояния")?;
    let temp = crate::apply::temp_path(path);
    if let Err(error) = fs::write(&temp, json + "\n") {
        // Не оставляем после сбоя частично записанный временный файл.
        let _ = fs::remove_file(&temp);
        return Err(error).with_context(|| format!("запись состояния `{}`", temp.display()));
    }
    if let Err(error) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(error)
            .with_context(|| format!("атомарная замена состояния `{}`", path.display()));
    }
    Ok(())
}

/// Читает списки доменов и подсетей из JSON-файла.
pub fn load_lists(path: Option<&Path>) -> Result<Lists> {
    let Some(path) = path else {
        return Ok(Lists::default());
    };
    let text =
        fs::read_to_string(path).with_context(|| format!("чтение списков `{}`", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("разбор списков `{}`", path.display()))
}

/// Провижининг выхода (`provision exit`) или статус (`provision status`).
fn cmd_provision(command: ProvisionCommand, runner: &dyn CommandRunner) -> Result<()> {
    match command {
        ProvisionCommand::Exit { host, name, fwmark } => {
            let report = crate::provision::provision_exit(runner, &host)
                .map_err(|error| anyhow::anyhow!("провижининг {host}: {error}"))?;
            println!(
                "{}",
                crate::provision::provision_output(&name, fwmark, &host, &report)
            );
        }
        ProvisionCommand::Status { host } => {
            let status = crate::provision::provision_status(runner, &host)
                .map_err(|error| anyhow::anyhow!("статус {host}: {error}"))?;
            println!("{status}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        parse_awg_source, AwgCommand, Cli, Command, ExitCommand, FallbackCommand, ForceArg,
        PanelCommand, ProvisionCommand, RecoverCommand,
    };
    use clap::Parser;

    #[test]
    fn awg_source_with_non_ascii_path_returns_error_not_panic() {
        // Многобайтный символ на месте первых шести байт: побайтовый срез
        // здесь раньше паниковал, теперь должна быть понятная ошибка чтения.
        let error = parse_awg_source("12345ф.conf").unwrap_err();
        assert!(
            format!("{error:#}").contains("чтение конфига AmneziaWG"),
            "неожиданная ошибка: {error:#}"
        );
    }

    #[test]
    fn parses_exit_list() {
        let cli = Cli::try_parse_from(["vpn-chain", "exit", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Exit {
                command: ExitCommand::List
            }
        ));
    }

    #[test]
    fn parses_exit_remove_with_name() {
        let cli = Cli::try_parse_from(["vpn-chain", "exit", "remove", "se"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Exit {
                command: ExitCommand::Remove { name }
            } if name == "se"
        ));
    }

    #[test]
    fn parses_awg_client_and_defaults() {
        use crate::cli::AwgCommand;
        let cli = Cli::try_parse_from(["vpn-chain", "awg", "client", "alice"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Awg {
                command: AwgCommand::Client { ref user, .. }
            } if user == "alice"
        ));

        let cli = Cli::try_parse_from([
            "vpn-chain",
            "awg",
            "client",
            "alice",
            "--public-key",
            "AAA=",
            "--dns",
            "1.1.1.1",
            "--allowed-ips",
            "0.0.0.0/1,128.0.0.0/1",
            "--keepalive",
            "15",
            "--out",
            "/tmp/a.conf",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Awg {
                command: AwgCommand::Client {
                    public_key: Some(ref key),
                    dns,
                    ref allowed_ips,
                    keepalive: 15,
                    ref out,
                    ..
                }
            } if key == "AAA="
                && dns.to_string() == "1.1.1.1"
                && allowed_ips == "0.0.0.0/1,128.0.0.0/1"
                && out.as_ref().is_some_and(|path| path == &std::path::PathBuf::from("/tmp/a.conf"))
        ));
    }

    #[test]
    fn parses_awg_apply_and_release() {
        let cli = Cli::try_parse_from(["vpn-chain", "awg", "apply"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Awg {
                command: AwgCommand::Apply
            }
        ));

        let cli = Cli::try_parse_from(["vpn-chain", "awg", "release", "--name", "se"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Awg {
                command: AwgCommand::Release { name: Some(name) }
            } if name == "se"
        ));
    }

    #[test]
    fn parses_provision_exit_and_status() {
        let cli = Cli::try_parse_from([
            "vpn-chain",
            "provision",
            "exit",
            "--host",
            "root@exit",
            "--name",
            "se",
            "--fwmark",
            "300",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Provision {
                command: ProvisionCommand::Exit { ref host, ref name, fwmark }
            } if host == "root@exit" && name == "se" && fwmark == 300
        ));

        let cli = Cli::try_parse_from(["vpn-chain", "provision", "status", "--host", "root@exit"])
            .unwrap();
        assert!(matches!(
            cli.command,
            Command::Provision {
                command: ProvisionCommand::Status { ref host }
            } if host == "root@exit"
        ));
    }

    #[test]
    fn parses_recover_subcommands() {
        let cli =
            Cli::try_parse_from(["vpn-chain", "recover", "run", "--once", "--dry-run"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Recover {
                command: RecoverCommand::Run {
                    once: true,
                    dry_run: true,
                    ..
                }
            }
        ));
        for (args, _) in [
            (vec!["recover", "status"], 0),
            (vec!["recover", "pause"], 0),
            (vec!["recover", "resume"], 0),
        ] {
            let mut full = vec!["vpn-chain"]
                .into_iter()
                .map(String::from)
                .collect::<Vec<_>>();
            full.extend(args.into_iter().map(String::from));
            Cli::try_parse_from(full).unwrap();
        }
    }

    #[test]
    fn parses_fallback_run() {
        let cli = Cli::try_parse_from([
            "vpn-chain",
            "fallback",
            "run",
            "--once",
            "--xray",
            "/usr/local/bin/xray",
            "--api",
            "127.0.0.1:10085",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Fallback {
                command: FallbackCommand::Run {
                    once: true,
                    ref xray,
                    ref api,
                    ref status_file,
                }
            } if xray.display().to_string() == "/usr/local/bin/xray"
                && api == "127.0.0.1:10085"
                && status_file.display().to_string() == "/run/vpn-chain/fallback-status.json"
        ));
    }

    #[test]
    fn parses_panel_serve_and_snapshot() {
        let cli = Cli::try_parse_from([
            "vpn-chain",
            "panel",
            "serve",
            "--bind",
            "127.0.0.1:9000",
            "--api",
            "127.0.0.1:10085",
            "--allow-non-loopback",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Panel {
                command: PanelCommand::Serve {
                    ref bind,
                    allow_non_loopback: true,
                    ref api,
                    ..
                }
            } if bind == "127.0.0.1:9000" && api == "127.0.0.1:10085"
        ));

        let cli = Cli::try_parse_from(["vpn-chain", "panel", "snapshot"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Panel {
                command: PanelCommand::Snapshot { .. }
            }
        ));
        // дефолты: loopback и стандартный порт
        let cli = Cli::try_parse_from(["vpn-chain", "panel", "serve"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Panel {
                command: PanelCommand::Serve {
                    ref bind,
                    allow_non_loopback: false,
                    ..
                }
            } if bind == "127.0.0.1:8787"
        ));
    }

    #[test]
    fn parses_exit_force() {
        let cli = Cli::try_parse_from(["vpn-chain", "exit", "force", "se", "xhttp"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Exit {
                command: ExitCommand::Force { ref name, force: ForceArg::Xhttp }
            } if name == "se"
        ));
        let cli = Cli::try_parse_from(["vpn-chain", "exit", "force", "se", "auto"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Exit {
                command: ExitCommand::Force {
                    force: ForceArg::Auto,
                    ..
                }
            }
        ));
        assert!(Cli::try_parse_from(["vpn-chain", "exit", "force", "se", "udp"]).is_err());
    }

    #[test]
    fn parses_fallback_status_file_override() {
        let cli = Cli::try_parse_from([
            "vpn-chain",
            "fallback",
            "run",
            "--status-file",
            "/tmp/fb.json",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Fallback {
                command: FallbackCommand::Run {
                    ref status_file,
                    ..
                }
            } if status_file.display().to_string() == "/tmp/fb.json"
        ));
    }

    #[test]
    fn parses_awg_setup_interface() {
        let cli = Cli::try_parse_from(["vpn-chain", "awg-setup", "awg-in"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::AwgSetup { ref iface } if iface == "awg-in"
        ));
    }
}
