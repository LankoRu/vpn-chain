//! OS-сторона AWG (design D2/D4/D5): жизненный цикл интерфейсов входа и
//! выходов, политика маршрутизации по fwmark и nft-правила tproxy.
//!
//! Все команды (`amneziawg-go`, `awg`, `ip`, `nft`) выполняются через порт
//! [`CommandRunner`] — аналог `ConfigValidator`/`Fetcher` из M1/M2: боевая
//! реализация запускает системные бинари, тесты подставляют mock и проверяют
//! последовательности без реальных интерфейсов (macOS не создаёт TUN).
//!
//! Идемпотентность: существование интерфейса проверяется `ip link show`,
//! адреса и маршруты назначаются через `replace`, `ip rule` пересоздаётся
//! (del перед add), nft-таблица пересоздаётся целиком — чужие правила не
//! затрагиваются. Release отсутствующего интерфейса/таблицы — не ошибка.
//! При сбое apply откатывает только то, что создал сам: уже живой интерфейс
//! не удаляется.

use std::fmt::Write as _;
use std::fs;
use std::io;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use ipnet::IpNet;
use thiserror::Error;

use crate::awg::{entrance_setconf, exit_setconf, AwgConfigError};
use crate::render::TPROXY_PORT;
use crate::state::{AwgPath, Exit, State, StateError, FWMARK_BASE};

/// Интерфейс серверного входа (design D2).
pub const ENTRANCE_IFACE: &str = "awg-in";
/// Марка tproxy входа; все марки ниже `FWMARK_BASE` зарезервированы (инвариант state).
const TPROXY_MARK: u32 = 1;
/// Таблица локальной доставки tproxy-пакетов (`local default dev lo`).
const TPROXY_TABLE: u32 = 100;
/// Собственная nft-таблица: пересоздаётся целиком, чужие не трогаем.
const NFT_TABLE: &str = "vpn_chain";
/// Максимальная длина имени интерфейса в Linux (IFNAMSIZ - 1).
const IFACE_NAME_MAX: usize = 15;
/// Ожидание появления TUN после запуска amneziawg-go: 50 × 100 мс = 5 с.
const LINK_WAIT_ATTEMPTS: u32 = 50;
const LINK_WAIT_DELAY: Duration = Duration::from_millis(100);

/// Результат команды: код возврата и потоки вывода.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Код возврата; -1 если процесс убит сигналом.
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.code == 0
    }
}

/// Порт выполнения системных команд (design D4).
pub trait CommandRunner {
    /// Выполняет команду и ждёт завершения; `Err` — сбой запуска.
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String>;

    /// Запускает демон в фоне без ожидания: `amneziawg-go -f` работает
    /// foreground-процессом, `run` заблокировался бы навсегда.
    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String>;

    /// Запуск демона с дополнительными переменными окружения.
    /// `amneziawg-go` без `WG_PROCESS_FOREGROUND=1` печатает баннер и выходит,
    /// поэтому userspace-демон запускается только так.
    fn spawn_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<(), String>;
}

/// Ссылка на раннер реализует сам порт — так можно передавать `&dyn CommandRunner`.
impl<T: CommandRunner + ?Sized> CommandRunner for &T {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        (**self).run(program, args)
    }

    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
        (**self).spawn(program, args)
    }

    fn spawn_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<(), String> {
        (**self).spawn_with_env(program, args, env)
    }
}

/// Боевой раннер: системные бинари через `std::process::Command`.
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let output = Command::new(program)
            .args(args)
            .output()
            .map_err(|error| format!("запуск `{program}`: {error}"))?;
        Ok(CommandOutput {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
        self.spawn_with_env(program, args, &[])
    }

    fn spawn_with_env(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
    ) -> Result<(), String> {
        // Потоки демона отвязываем от процесса: иначе pipe держал бы родителя.
        let mut command = Command::new(program);
        for (key, value) in env {
            command.env(key, value);
        }
        command
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|error| format!("запуск `{program}`: {error}"))?;
        Ok(())
    }
}

/// Ошибки применения/снятия AWG-интерфейсов.
#[derive(Debug, Error)]
pub enum AwgApplyError {
    #[error("невалидное состояние: {0}")]
    InvalidState(#[from] StateError),
    #[error("генерация AWG-конфига: {0}")]
    Config(#[from] AwgConfigError),
    #[error("выход `{0}` не найден")]
    ExitNotFound(String),
    #[error("интерфейс `{0}` не найден")]
    InterfaceNotFound(String),
    #[error("в состоянии нет параметров AWG-входа")]
    NoAwgEntrance,
    #[error("у выхода `{0}` нет AWG-пути")]
    ExitWithoutAwg(String),
    #[error("имя интерфейса `{iface}` длиннее {IFACE_NAME_MAX} символов (выход `{exit}`)")]
    InterfaceNameTooLong { exit: String, iface: String },
    #[error("команда `{command}` завершилась с ошибкой: {detail}")]
    Command { command: String, detail: String },
    #[error("интерфейс `{0}` не появился после запуска amneziawg-go")]
    InterfaceTimeout(String),
    #[error("подсеть входа {0} не содержит хостов")]
    SubnetWithoutHosts(IpNet),
    #[error("временный файл `{path}`: {source}")]
    TempFile { path: PathBuf, source: io::Error },
}

/// Поднимает AWG-вход и все выходы с AWG-путём: интерфейсы, адреса,
/// маршрутизацию по fwmark и nft tproxy входа. Идемпотентно; при сбое
/// откатывает созданные им интерфейсы (уже живые не трогает).
pub fn apply_awg(state: &State, runner: &dyn CommandRunner) -> Result<(), AwgApplyError> {
    state.validate()?;
    if state.entrance.awg.is_some() {
        apply_entrance(state, runner)?;
    }
    for exit in &state.exits {
        if let Some(path) = &exit.awg {
            apply_exit(exit, path, runner)?;
        }
    }
    Ok(())
}

/// Снимает AWG-интерфейсы и связанные правила. `name` — имя выхода:
/// снимается только он (по имени интерфейса, даже если выхода уже нет в
/// состоянии); `name` = `awg-in` — только вход, выходы остаются в работе;
/// `None` — все выходы с AWG-путём и вход (nft,
/// tproxy-маршрутизация). Состояние для teardown не валидируется: снять
/// интерфейсы нужно и при изменённом/невалидном state. Отсутствие
/// интерфейса/правил — не ошибка.
pub fn release_awg(
    state: &State,
    name: Option<&str>,
    runner: &dyn CommandRunner,
) -> Result<(), AwgApplyError> {
    match name {
        // Имя входа — не выход: иначе `release --name awg-in` молча полезло бы
        // за интерфейсом `awg-awg-in`, а полный release снял бы живые выходы.
        Some(ENTRANCE_IFACE) | Some("in") => return release_entrance(runner),
        Some(name) => {
            let exit = state.exits.iter().find(|exit| exit.name == name);
            match exit {
                Some(exit) if exit.awg.is_some() => release_exit(exit, runner)?,
                _ => {
                    let iface = exit_interface_name(name)?;
                    release_interface_by_name(&iface, runner)?;
                }
            }
        }
        None => {
            for exit in &state.exits {
                if exit.awg.is_some() {
                    release_exit(exit, runner)?;
                }
            }
            if state.entrance.awg.is_some() {
                release_entrance(runner)?;
            }
        }
    }
    Ok(())
}

/// Настраивает один уже созданный AWG-интерфейс (`awg-setup %i` из юнита
/// `vpn-chain-awg@`): интерфейс поднимает сам `amneziawg-go -f %i`, команда
/// только применяет конфиг, адреса, маршрутизацию и nft. Интерфейс входа —
/// `awg-in`, выхода — `awg-<name>`.
pub fn setup_awg_interface(
    state: &State,
    iface: &str,
    runner: &dyn CommandRunner,
) -> Result<(), AwgApplyError> {
    state.validate()?;
    if iface == ENTRANCE_IFACE {
        if state.entrance.awg.is_none() {
            return Err(AwgApplyError::NoAwgEntrance);
        }
        wait_link(runner, iface)?;
        return apply_entrance(state, runner);
    }
    let Some(name) = iface.strip_prefix("awg-") else {
        return Err(AwgApplyError::InterfaceNotFound(iface.to_string()));
    };
    let exit = state
        .exits
        .iter()
        .find(|exit| exit.name == name)
        .ok_or_else(|| AwgApplyError::ExitNotFound(name.to_string()))?;
    let path = exit
        .awg
        .as_ref()
        .ok_or_else(|| AwgApplyError::ExitWithoutAwg(exit.name.clone()))?;
    wait_link(runner, iface)?;
    apply_exit(exit, path, runner)
}

/// Ждёт появления интерфейса: TUN поднимает `amneziawg-go` из ExecStart
/// юнита, и к моменту ExecStartPost он может быть ещё не готов.
fn wait_link(runner: &dyn CommandRunner, iface: &str) -> Result<(), AwgApplyError> {
    for _ in 0..LINK_WAIT_ATTEMPTS {
        if link_exists(runner, iface) {
            return Ok(());
        }
        thread::sleep(LINK_WAIT_DELAY);
    }
    Err(AwgApplyError::InterfaceTimeout(iface.to_string()))
}

/// Текст nft-правил входа (design D5): tproxy TCP/UDP подсети в xray и
/// ОБЯЗАТЕЛЬНЫЙ `input mark 1 accept` — без него TPROXY-пакеты с dport ≠ 443
/// дропаются input-хуком (Xray #7396 закрыт как не-баг). Идемпотентность:
/// своя таблица создаётся-удаляется-пересоздаётся целиком, чужие правила
/// не затрагиваются.
pub fn entrance_nft_rules(subnet: &IpNet) -> String {
    // nft требует явное семейство в tproxy-операторе (`tproxy ip to ...`),
    // иначе: "conflicting protocols specified: ip vs. unknown".
    let (saddr, tproxy) = if subnet.addr().is_ipv4() {
        ("ip saddr", "tproxy ip to :")
    } else {
        ("ip6 saddr", "tproxy ip6 to :")
    };
    format!(
        "table inet {NFT_TABLE}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         \tchain prerouting {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tiifname \"{ENTRANCE_IFACE}\" {saddr} {subnet} meta l4proto {{ tcp, udp }} {tproxy}{TPROXY_PORT} meta mark set {TPROXY_MARK}\n\
         \t}}\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tmeta mark != {TPROXY_MARK} tcp dport {TPROXY_PORT} drop\n\
         \t\tmeta mark != {TPROXY_MARK} udp dport {TPROXY_PORT} drop\n\
         \t\tmeta mark {TPROXY_MARK} accept\n\
         \t}}\n\
         }}\n"
    )
}

/// Имя интерфейса выхода: `awg-<name>` (design D2), с ограничением IFNAMSIZ.
fn exit_interface(exit: &Exit) -> Result<String, AwgApplyError> {
    exit_interface_name(&exit.name)
}

fn exit_interface_name(name: &str) -> Result<String, AwgApplyError> {
    let iface = format!("awg-{name}");
    if iface.len() > IFACE_NAME_MAX {
        return Err(AwgApplyError::InterfaceNameTooLong {
            exit: name.to_string(),
            iface,
        });
    }
    Ok(iface)
}

/// Адрес серверного интерфейса входа: первый хост подсети с её маской
/// (например 10.9.0.1/24). В setconf не передаётся — назначает `ip addr`.
fn entrance_address(subnet: &IpNet) -> Result<String, AwgApplyError> {
    // Явно network + 1: ipnet::hosts() для IPv6 начинает с адреса подсети
    // (fd00::), а не с первого хоста. Переполнение возможно только для
    // подсети из всех единиц — хостов в ней нет.
    let host = match subnet.network() {
        IpAddr::V4(net) => {
            let host = u32::from(net)
                .checked_add(1)
                .ok_or(AwgApplyError::SubnetWithoutHosts(*subnet))?;
            IpAddr::V4(host.into())
        }
        IpAddr::V6(net) => {
            let host = u128::from(net)
                .checked_add(1)
                .ok_or(AwgApplyError::SubnetWithoutHosts(*subnet))?;
            IpAddr::V6(host.into())
        }
    };
    Ok(format!("{host}/{}", subnet.prefix_len()))
}

fn apply_entrance(state: &State, runner: &dyn CommandRunner) -> Result<(), AwgApplyError> {
    let awg = state
        .entrance
        .awg
        .as_ref()
        .expect("вызывается только при заданном AWG-входе");
    let existed = link_exists(runner, ENTRANCE_IFACE);
    let outcome = (|| -> Result<(), AwgApplyError> {
        ensure_interface(runner, ENTRANCE_IFACE, existed)?;
        setconf(runner, ENTRANCE_IFACE, &entrance_setconf(state)?)?;
        let address = entrance_address(&awg.subnet)?;
        run_ok(
            runner,
            "ip",
            &["addr", "replace", &address, "dev", ENTRANCE_IFACE],
        )?;
        let mtu = awg.mtu.to_string();
        run_ok(
            runner,
            "ip",
            &["link", "set", "dev", ENTRANCE_IFACE, "mtu", &mtu],
        )?;
        run_ok(runner, "ip", &["link", "set", "dev", ENTRANCE_IFACE, "up"])?;

        // Доставка tproxy-пакетов в xray: fwmark 1 -> таблица 100 -> lo.
        let mark = format!("{TPROXY_MARK:#x}");
        let table = TPROXY_TABLE.to_string();
        let _ = runner.run("ip", &["rule", "del", "fwmark", &mark, "lookup", &table]);
        run_ok(
            runner,
            "ip",
            &["rule", "add", "fwmark", &mark, "lookup", &table],
        )?;
        run_ok(
            runner,
            "ip",
            &[
                "route", "replace", "local", "default", "dev", "lo", "table", &table,
            ],
        )?;

        let rules = entrance_nft_rules(&awg.subnet);
        let path = write_private_temp("nft", &rules)?;
        let path_str = path.to_string_lossy();
        let result = run_ok(runner, "nft", &["-f", &path_str]);
        let _ = fs::remove_file(&path);
        result
    })();
    if outcome.is_err() && !existed {
        // Откат только что созданного входа; ошибку отката не подменяем.
        let _ = release_entrance(runner);
    }
    outcome
}

fn apply_exit(
    exit: &Exit,
    path: &AwgPath,
    runner: &dyn CommandRunner,
) -> Result<(), AwgApplyError> {
    let iface = exit_interface(exit)?;
    let existed = link_exists(runner, &iface);
    let outcome = (|| -> Result<(), AwgApplyError> {
        ensure_interface(runner, &iface, existed)?;
        setconf(runner, &iface, &exit_setconf(path))?;
        for address in &path.address {
            let address = address.to_string();
            run_ok(runner, "ip", &["addr", "replace", &address, "dev", &iface])?;
        }
        if let Some(mtu) = path.mtu {
            let mtu = mtu.to_string();
            run_ok(runner, "ip", &["link", "set", "dev", &iface, "mtu", &mtu])?;
        }
        run_ok(runner, "ip", &["link", "set", "dev", &iface, "up"])?;

        // Политика выхода: fwmark -> таблица (= fwmark) -> default dev.
        let mark = format!("{:#x}", exit.fwmark);
        let table = exit.fwmark.to_string();
        let _ = runner.run("ip", &["rule", "del", "fwmark", &mark, "lookup", &table]);
        run_ok(
            runner,
            "ip",
            &["rule", "add", "fwmark", &mark, "lookup", &table],
        )?;
        run_ok(
            runner,
            "ip",
            &[
                "route", "replace", "default", "dev", &iface, "table", &table,
            ],
        )?;
        Ok(())
    })();
    if outcome.is_err() && !existed {
        let _ = teardown_exit(exit, &iface, runner);
    }
    outcome
}

fn release_exit(exit: &Exit, runner: &dyn CommandRunner) -> Result<(), AwgApplyError> {
    let iface = exit_interface(exit)?;
    teardown_exit(exit, &iface, runner)
}

/// Снимает правила выхода и интерфейс. Отсутствие правила/интерфейса — не
/// ошибка; таблица маршрутизации принадлежит выходу (fwmark уникален).
fn teardown_exit(
    exit: &Exit,
    iface: &str,
    runner: &dyn CommandRunner,
) -> Result<(), AwgApplyError> {
    // Невалидная (изменённая) марка могла бы указывать на таблицу tproxy
    // (100 = 0x64): правила/таблицу такого выхода не трогаем.
    if exit.fwmark >= FWMARK_BASE {
        let mark = format!("{:#x}", exit.fwmark);
        let table = exit.fwmark.to_string();
        let _ = runner.run("ip", &["rule", "del", "fwmark", &mark, "lookup", &table]);
        run_ok(runner, "ip", &["route", "flush", "table", &table])?;
    }
    if link_exists(runner, iface) {
        // Удаление TUN завершает процесс amneziawg-go.
        run_ok(runner, "ip", &["link", "del", iface])?;
    }
    Ok(())
}

/// Снимает интерфейс по имени, не трогая правила/таблицы: имя известно, а
/// fwmark выхода мог исчезнуть из состояния. Отсутствие интерфейса — не ошибка.
fn release_interface_by_name(iface: &str, runner: &dyn CommandRunner) -> Result<(), AwgApplyError> {
    if link_exists(runner, iface) {
        run_ok(runner, "ip", &["link", "del", iface])?;
    }
    Ok(())
}

fn release_entrance(runner: &dyn CommandRunner) -> Result<(), AwgApplyError> {
    if run_ok(runner, "nft", &["list", "table", "inet", NFT_TABLE]).is_ok() {
        run_ok(runner, "nft", &["delete", "table", "inet", NFT_TABLE])?;
    }
    let mark = format!("{TPROXY_MARK:#x}");
    let table = TPROXY_TABLE.to_string();
    let _ = runner.run("ip", &["rule", "del", "fwmark", &mark, "lookup", &table]);
    run_ok(runner, "ip", &["route", "flush", "table", &table])?;
    if link_exists(runner, ENTRANCE_IFACE) {
        run_ok(runner, "ip", &["link", "del", ENTRANCE_IFACE])?;
    }
    Ok(())
}

/// Создаёт интерфейс, если его ещё нет: `amneziawg-go -f` в фоне + ожидание
/// появления TUN. Уже существующий (например, поднят systemd-юнитом) не
/// пересоздаётся.
fn ensure_interface(
    runner: &dyn CommandRunner,
    iface: &str,
    existed: bool,
) -> Result<(), AwgApplyError> {
    if existed {
        return Ok(());
    }
    runner
        .spawn_with_env(
            "amneziawg-go",
            &["-f", iface],
            &[("WG_PROCESS_FOREGROUND", "1")],
        )
        .map_err(|detail| AwgApplyError::Command {
            command: format!("amneziawg-go -f {iface}"),
            detail,
        })?;
    for _ in 0..LINK_WAIT_ATTEMPTS {
        if link_exists(runner, iface) {
            return Ok(());
        }
        thread::sleep(LINK_WAIT_DELAY);
    }
    Err(AwgApplyError::InterfaceTimeout(iface.to_string()))
}

/// Применяет конфиг через `awg setconf <iface> <файл>`; временный файл
/// удаляется и при успехе, и при сбое.
fn setconf(runner: &dyn CommandRunner, iface: &str, config: &str) -> Result<(), AwgApplyError> {
    let path = write_private_temp(iface, config)?;
    let path_str = path.to_string_lossy();
    let result = run_ok(runner, "awg", &["setconf", iface, &path_str]);
    let _ = fs::remove_file(&path);
    result
}

fn link_exists(runner: &dyn CommandRunner, iface: &str) -> bool {
    runner
        .run("ip", &["link", "show", iface])
        .map(|output| output.success())
        .unwrap_or(false)
}

/// Команда с проверкой кода возврата; в ошибку попадает и stderr, и stdout
/// (ip/nft печатают диагностику в оба потока).
fn run_ok(runner: &dyn CommandRunner, program: &str, args: &[&str]) -> Result<(), AwgApplyError> {
    let command = display_command(program, args);
    let output = runner
        .run(program, args)
        .map_err(|detail| AwgApplyError::Command {
            command: command.clone(),
            detail,
        })?;
    if output.success() {
        return Ok(());
    }
    let mut detail = format!("код {}", output.code);
    for stream in [&output.stderr, &output.stdout] {
        let text = stream.trim();
        if !text.is_empty() {
            let _ = write!(detail, ": {text}");
            break;
        }
    }
    Err(AwgApplyError::Command { command, detail })
}

fn display_command(program: &str, args: &[&str]) -> String {
    let mut line = program.to_string();
    for arg in args {
        let _ = write!(line, " {arg}");
    }
    line
}

/// Временный файл с приватным содержимым (приватные ключи AWG): права 0600,
/// уникальное имя (pid + счётчик — параллельные вызовы не пересекаются).
fn write_private_temp(label: &str, contents: &str) -> Result<PathBuf, AwgApplyError> {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "vpn-chain-awg-{label}.{}.{}.conf",
        std::process::id(),
        TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|source| AwgApplyError::TempFile {
            path: path.clone(),
            source,
        })?;
    file.write_all(contents.as_bytes())
        .map_err(|source| AwgApplyError::TempFile {
            path: path.clone(),
            source,
        })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entrance_address_is_first_host_with_subnet_prefix() {
        let subnet: IpNet = "10.9.0.0/24".parse().unwrap();
        assert_eq!(entrance_address(&subnet).unwrap(), "10.9.0.1/24");
        let subnet: IpNet = "fd00::/64".parse().unwrap();
        assert_eq!(entrance_address(&subnet).unwrap(), "fd00::1/64");
    }

    #[test]
    fn entrance_address_rejects_full_subnet_without_overflow() {
        // 255.255.255.255/32: network + 1 переполняет адресное пространство;
        // функция возвращает ошибку вместо паники.
        let subnet: IpNet = "255.255.255.255/32".parse().unwrap();
        assert!(matches!(
            entrance_address(&subnet),
            Err(AwgApplyError::SubnetWithoutHosts(_))
        ));
    }

    #[test]
    fn exit_interface_enforces_ifnamesiz() {
        let mut exit = Exit {
            name: "se".to_string(),
            fwmark: 0x100,
            force: crate::state::ForceMode::Awg,
            reality: None,
            xhttp: None,
            awg: None,
            path_order: None,
        };
        assert_eq!(exit_interface(&exit).unwrap(), "awg-se");
        // awg- + 12 символов = 16 > 15.
        exit.name = "abcdefghijkl".to_string();
        assert!(matches!(
            exit_interface(&exit),
            Err(AwgApplyError::InterfaceNameTooLong { .. })
        ));
    }

    #[test]
    fn system_runner_runs_and_reports_commands() {
        let runner = SystemCommandRunner;
        let output = runner.run("echo", &["vpn-chain"]).unwrap();
        assert!(output.success());
        assert_eq!(output.stdout.trim(), "vpn-chain");

        let output = runner.run("false", &[]).unwrap();
        assert!(!output.success());

        assert!(runner.run("vpn-chain-no-such-binary", &[]).is_err());
        runner.spawn("true", &[]).unwrap();
    }
}
