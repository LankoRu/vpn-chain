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
    DefaultRoute, Entrance, Exit, ForceMode, Probes, RealityInbound, State, FWMARK_BASE,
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
    /// Детерминированный перебор протоколов выходов (M6.5).
    Fallback {
        #[command(subcommand)]
        command: FallbackCommand,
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
    },
}

/// Операции с AWG-интерфейсами.
#[derive(Debug, Subcommand)]
pub enum AwgCommand {
    /// Поднять AWG-вход и выходы с AWG-путём (идемпотентно).
    Apply,
    /// Снять AWG-интерфейсы; без `--name` — все вместе со входом.
    Release {
        /// Имя выхода; по умолчанию снимаются все выходы и вход.
        #[arg(long)]
        name: Option<String>,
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
        Command::Provision { command } => cmd_provision(command, runner),
        Command::Awg { command } => cmd_awg(&state_path, command, runner),
        Command::AwgSetup { iface } => cmd_awg_setup(&state_path, &iface, runner),
        Command::Fallback { command } => cmd_fallback(&state_path, command),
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
    }
}

/// Команда `fallback`: контроллер перебора (см. [`crate::fallback`]).
fn cmd_fallback(state_path: &Path, command: FallbackCommand) -> Result<()> {
    use crate::fallback::{
        parse_probe_interval, FallbackConfig, FallbackController, SocksHttpGetProbe,
        XrayBalancerOverride, RECONCILE_EVERY_TICKS,
    };
    let FallbackCommand::Run { once, xray, api } = command;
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
        if controller.tick_count() % RECONCILE_EVERY_TICKS == 0 {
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
            match name {
                Some(name) => println!("AWG-интерфейс выхода `{name}` снят"),
                None => println!("AWG-интерфейсы сняты"),
            }
        }
    }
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
        parse_awg_source, AwgCommand, Cli, Command, ExitCommand, FallbackCommand, ProvisionCommand,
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
                }
            } if xray.display().to_string() == "/usr/local/bin/xray" && api == "127.0.0.1:10085"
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
