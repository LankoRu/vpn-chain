//! Интеграционные тесты CLI AWG-команд (задача 6.1): `awg apply`,
//! `awg release`, `awg release --name` и `awg-setup` поверх временного
//! состояния. Системные команды выполняет mock-раннер: реальные интерфейсы
//! не создаются (macOS не создаёт TUN).

use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::Parser;
use vpn_chain::awg_apply::{CommandOutput, CommandRunner};
use vpn_chain::cli::{
    run_with_runner, save_state, Cli, SystemRestarterProvider, SystemValidatorProvider,
};
use vpn_chain::parsers::parse_awg_conf;
use vpn_chain::state::{
    AwgInbound, DefaultRoute, Entrance, Exit, ForceMode, Panel, Probes, RealityInbound, State, User,
};

const AWG_CONF: &str = include_str!("fixtures/awg.conf");

/// Временная директория теста; удаляется при выходе.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "vpn-chain-awg-cli-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("создание временной директории");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Mock-раннер: записывает команды, интерфейсы и правила считает как ОС.
#[derive(Default)]
struct MockRunner {
    commands: RefCell<Vec<String>>,
    links: RefCell<Vec<String>>,
}

impl MockRunner {
    /// Команды строкой; пути временных файлов нормализуются в `<tmp>`.
    fn commands(&self) -> Vec<String> {
        self.commands.borrow().clone()
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let mut line = program.to_string();
        for arg in args {
            line.push(' ');
            if arg.contains("vpn-chain-awg-") {
                line.push_str("<tmp>");
            } else {
                line.push_str(arg);
            }
        }
        self.commands.borrow_mut().push(line);

        let ok = CommandOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
        let owned: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
        let slice: Vec<&str> = owned.iter().map(String::as_str).collect();
        match (program, slice.as_slice()) {
            ("ip", ["link", "show", name]) => {
                if self.links.borrow().iter().any(|link| link == name) {
                    Ok(ok)
                } else {
                    Ok(CommandOutput {
                        code: 1,
                        stdout: String::new(),
                        stderr: format!("Device \"{name}\" does not exist."),
                    })
                }
            }
            ("ip", ["link", "del", name]) => {
                self.links.borrow_mut().retain(|link| link != name);
                Ok(ok)
            }
            _ => Ok(ok),
        }
    }

    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
        let mut line = program.to_string();
        for arg in args {
            line.push(' ');
            line.push_str(arg);
        }
        self.commands.borrow_mut().push(line);
        if program == "amneziawg-go" && args.first().copied() == Some("-f") {
            self.links.borrow_mut().push(args[1].to_string());
        }
        Ok(())
    }

    fn spawn_with_env(
        &self,
        program: &str,
        args: &[&str],
        _env: &[(&str, &str)],
    ) -> Result<(), String> {
        self.spawn(program, args)
    }
}

/// Состояние с AWG-входом, пользователем и AWG-выходом.
fn sample_state() -> State {
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: "entrance-reality-key".to_string(),
                short_ids: vec![String::new()],
                dest: "127.0.0.1:8443".to_string(),
            },
            awg: Some(AwgInbound {
                private_key: "entrance-awg-private-key".to_string(),
                listen_port: 443,
                subnet: "10.9.0.0/24".parse().unwrap(),
                mtu: 1280,
                obfuscation: Default::default(),
            }),
            ru_egress_ip: None,
        },
        users: vec![User {
            id: 1,
            name: "alice".to_string(),
            reality_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            awg_public_key: "alice-awg-public-key".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }],
        exits: vec![Exit {
            name: "se".to_string(),
            fwmark: 0x100,
            force: ForceMode::Awg,
            reality: None,
            xhttp: None,
            awg: Some(parse_awg_conf(AWG_CONF).unwrap()),
            path_order: None,
        }],
        pins: vec![],
        custom_direct: vec![],
        custom_blocked: vec![],
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 3,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Balancer,
        panel: Panel::default(),
    }
}

/// Состояние во временном файле.
fn write_state(dir: &TempDir) -> PathBuf {
    let path = dir.join("state.json");
    save_state(&path, &sample_state()).expect("запись состояния");
    path
}

/// Выполняет CLI-команду с mock-раннером.
fn run_cli(args: &[&str], runner: &MockRunner) -> anyhow::Result<()> {
    let cli = Cli::try_parse_from(args).expect("разбор аргументов CLI");
    run_with_runner(
        cli,
        &SystemValidatorProvider,
        &SystemRestarterProvider,
        runner,
    )
}

#[test]
fn awg_apply_runs_entrance_and_exit_commands() {
    let dir = TempDir::new("apply");
    let state = write_state(&dir);
    let runner = MockRunner::default();

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "apply",
        ],
        &runner,
    )
    .unwrap();

    let commands = runner.commands();
    assert!(commands.iter().any(|cmd| cmd == "amneziawg-go -f awg-in"));
    assert!(commands.iter().any(|cmd| cmd == "amneziawg-go -f awg-se"));
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip addr replace 10.9.0.1/24 dev awg-in"));
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip rule add fwmark 0x100 lookup 256"));
    assert!(commands.iter().any(|cmd| cmd == "nft -f <tmp>"));
}

#[test]
fn awg_release_removes_interfaces_and_rules() {
    let dir = TempDir::new("release");
    let state = write_state(&dir);
    let runner = MockRunner::default();

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "apply",
        ],
        &runner,
    )
    .unwrap();
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "release",
        ],
        &runner,
    )
    .unwrap();

    let commands = runner.commands();
    assert!(commands.iter().any(|cmd| cmd == "ip link del awg-se"));
    assert!(commands.iter().any(|cmd| cmd == "ip link del awg-in"));
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip rule del fwmark 0x100 lookup 256"));
}

#[test]
fn awg_release_with_name_keeps_entrance() {
    let dir = TempDir::new("release-name");
    let state = write_state(&dir);
    let runner = MockRunner::default();

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "apply",
        ],
        &runner,
    )
    .unwrap();
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "release",
            "--name",
            "se",
        ],
        &runner,
    )
    .unwrap();

    let commands = runner.commands();
    assert!(commands.iter().any(|cmd| cmd == "ip link del awg-se"));
    assert!(!commands.iter().any(|cmd| cmd == "ip link del awg-in"));
}

#[test]
fn awg_release_with_unknown_name_removes_interface_by_name() {
    // Выхода нет в state, но интерфейс остался: release снимает его по имени.
    let dir = TempDir::new("release-unknown");
    let state = write_state(&dir);
    let runner = MockRunner::default();
    runner.links.borrow_mut().push("awg-missing".to_string());

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "release",
            "--name",
            "missing",
        ],
        &runner,
    )
    .unwrap();

    assert!(runner
        .commands()
        .iter()
        .any(|cmd| cmd == "ip link del awg-missing"));
}

#[test]
fn awg_setup_configures_existing_interface_without_spawning() {
    let dir = TempDir::new("setup");
    let state = write_state(&dir);
    let runner = MockRunner::default();
    // Интерфейс уже поднят `amneziawg-go -f awg-se` (ExecStart юнита).
    runner.links.borrow_mut().push("awg-se".to_string());

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg-setup",
            "awg-se",
        ],
        &runner,
    )
    .unwrap();

    let commands = runner.commands();
    // Интерфейс не пересоздаётся — только настраивается.
    assert!(!commands.iter().any(|cmd| cmd.starts_with("amneziawg-go")));
    assert!(commands
        .iter()
        .any(|cmd| cmd.starts_with("awg setconf awg-se")));
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip rule add fwmark 0x100 lookup 256"));
}

#[test]
fn awg_setup_of_entrance_configures_tproxy_and_nft() {
    let dir = TempDir::new("setup-entrance");
    let state = write_state(&dir);
    let runner = MockRunner::default();
    // Интерфейс входа поднят юнитом (`amneziawg-go -f awg-in`).
    runner.links.borrow_mut().push("awg-in".to_string());

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg-setup",
            "awg-in",
        ],
        &runner,
    )
    .unwrap();

    let commands = runner.commands();
    assert!(!commands.iter().any(|cmd| cmd.starts_with("amneziawg-go")));
    assert!(commands
        .iter()
        .any(|cmd| cmd.starts_with("awg setconf awg-in")));
    // Доставка tproxy-пакетов в xray: fwmark 1 -> таблица 100 -> lo, и nft.
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip rule add fwmark 0x1 lookup 100"));
    assert!(commands
        .iter()
        .any(|cmd| cmd == "ip route replace local default dev lo table 100"));
    assert!(commands.iter().any(|cmd| cmd == "nft -f <tmp>"));
}

#[test]
fn awg_setup_of_unknown_interface_fails() {
    let dir = TempDir::new("setup-unknown");
    let state = write_state(&dir);
    let runner = MockRunner::default();

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg-setup",
            "awg-nope",
        ],
        &runner,
    )
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("nope"),
        "неожиданная ошибка: {error:#}"
    );
}

// --- выдача клиентского конфига AWG-входа (awg client) ---

/// Приватный ключ входа из RFC 7748 (Alice) — нужен валидный base64-ключ,
/// чтобы выводить публичный ключ сервера.
const ENTRANCE_AWG_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
const ENTRANCE_AWG_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

/// Состояние с настоящими ключами (fake-строки в выборке не годятся: ключи
/// выводятся через x25519).
fn write_state_with_keys(dir: &TempDir) -> PathBuf {
    let mut state = sample_state();
    state.entrance.awg.as_mut().unwrap().private_key = ENTRANCE_AWG_PRIVATE.to_string();
    state.users[0].awg_public_key = vpn_chain::awg::generate_awg_keypair().unwrap().1;
    let path = dir.join("state.json");
    save_state(&path, &state).expect("запись состояния");
    path
}

fn key_of_private(private: &str) -> String {
    vpn_chain::awg::x25519_public(private).unwrap()
}

#[test]
fn awg_client_writes_ready_conf_and_updates_identity() {
    let dir = TempDir::new("client-conf");
    let state = write_state_with_keys(&dir);
    let conf = dir.join("alice-awg.conf");
    let runner = MockRunner::default();

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "client",
            "alice",
            "--out",
            conf.to_str().unwrap(),
        ],
        &runner,
    )
    .unwrap();

    let text = fs::read_to_string(&conf).expect("конфиг записан");
    assert!(text.contains("[Interface]"), "{text}");
    assert!(text.contains("[Peer]"), "{text}");
    assert!(text.contains("Address = 10.9.0.2/24"), "{text}");
    assert!(text.contains("DNS = 77.88.8.8"), "{text}");
    assert!(text.contains("MTU = 1280"), "{text}");
    assert!(text.contains("Endpoint = vpn.example.org:443"), "{text}");
    assert!(text.contains("PersistentKeepalive = 25"), "{text}");
    assert!(
        text.contains(&format!("PublicKey = {ENTRANCE_AWG_PUBLIC}")),
        "публичный ключ сервера не выведен: {text}"
    );
    // секрет входа в клиентский конфиг не попадает
    assert!(!text.contains(ENTRANCE_AWG_PRIVATE), "{text}");

    // приватный ключ клиента из конфига согласован с состоянием
    let private = text
        .lines()
        .find_map(|line| line.strip_prefix("PrivateKey = "))
        .expect("PrivateKey в конфиге")
        .trim()
        .to_string();
    let st = vpn_chain::cli::load_state(&state).unwrap();
    assert_eq!(st.users[0].awg_public_key, key_of_private(&private));

    // файл с приватным ключом — только для владельца
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&conf).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "права конфига: {mode:o}");
    }
}

#[test]
fn awg_client_repeat_rotates_identity() {
    let dir = TempDir::new("client-rotate");
    let state = write_state_with_keys(&dir);
    let first = dir.join("first.conf");
    let second = dir.join("second.conf");
    let runner = MockRunner::default();
    let base = [
        "vpn-chain",
        "--state",
        state.to_str().unwrap(),
        "awg",
        "client",
        "alice",
    ];

    run_cli(
        &[&base[..], &["--out", first.to_str().unwrap()][..]].concat(),
        &runner,
    )
    .unwrap();
    let key_first = vpn_chain::cli::load_state(&state).unwrap().users[0]
        .awg_public_key
        .clone();
    run_cli(
        &[&base[..], &["--out", second.to_str().unwrap()][..]].concat(),
        &runner,
    )
    .unwrap();
    let key_second = vpn_chain::cli::load_state(&state).unwrap().users[0]
        .awg_public_key
        .clone();

    assert_ne!(key_first, key_second, "перевыпуск должен менять identity");
    // старый конфиг больше не соответствует состоянию
    let old = fs::read_to_string(&first).unwrap();
    let old_private = old
        .lines()
        .find_map(|line| line.strip_prefix("PrivateKey = "))
        .unwrap()
        .trim();
    assert_ne!(key_of_private(old_private), key_second);
}

#[test]
fn awg_client_accepts_client_generated_public_key() {
    let dir = TempDir::new("client-pub");
    let state = write_state_with_keys(&dir);
    let runner = MockRunner::default();
    let client_public = vpn_chain::awg::generate_awg_keypair().unwrap().1;

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "awg",
            "client",
            "alice",
            "--public-key",
            &client_public,
        ],
        &runner,
    )
    .unwrap();

    let st = vpn_chain::cli::load_state(&state).unwrap();
    assert_eq!(st.users[0].awg_public_key, client_public);
    // конфиг не писался: секретов на сервере нет
    assert_eq!(
        fs::read_dir(&dir.path).unwrap().count(),
        1,
        "в временной директории должен быть только state.json"
    );
}

#[test]
fn awg_client_rejects_bad_input_without_touching_state() {
    let dir = TempDir::new("client-bad");
    let state = write_state_with_keys(&dir);
    let runner = MockRunner::default();
    let before = fs::read_to_string(&state).unwrap();
    let base = [
        "vpn-chain",
        "--state",
        state.to_str().unwrap(),
        "awg",
        "client",
    ];

    // кривой публичный ключ
    let error = run_cli(
        &[&base[..], &["alice", "--public-key", "не-ключ"][..]].concat(),
        &runner,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("публичный ключ клиента"), "{error}");

    // неизвестный пользователь
    let error = run_cli(&[&base[..], &["nobody"][..]].concat(), &runner)
        .unwrap_err()
        .to_string();
    assert!(error.contains("не найден"), "{error}");
    assert!(
        error.contains("alice"),
        "должен перечислить доступных: {error}"
    );

    assert_eq!(
        fs::read_to_string(&state).unwrap(),
        before,
        "состояние не тронуто"
    );
}

#[test]
fn awg_client_requires_awg_entrance() {
    let dir = TempDir::new("client-noawg");
    let mut state = sample_state();
    state.entrance.awg = None;
    state.users.clear();
    let path = dir.join("state.json");
    save_state(&path, &state).unwrap();
    let runner = MockRunner::default();

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            path.to_str().unwrap(),
            "awg",
            "client",
            "alice",
        ],
        &runner,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("entrance.awg"), "{error}");
}
