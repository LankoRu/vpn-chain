//! Интеграционные тесты M5: `vpn-chain user …` поверх временного состояния.
//!
//! Системные команды — mock-раннер (реальные интерфейсы не создаются),
//! валидатор конфига и рестартер сервиса — mock-объекты: `xray` и `systemctl`
//! в тестах не участвуют.

use std::cell::RefCell;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use clap::Parser;
use vpn_chain::apply::{ConfigValidator, ServiceRestarter};
use vpn_chain::awg_apply::{CommandOutput, CommandRunner};
use vpn_chain::cli::{run_with_runner, save_state, Cli, RestarterProvider, ValidatorProvider};
use vpn_chain::parsers::parse_vless;
use vpn_chain::state::{
    AwgInbound, DefaultRoute, Entrance, Panel, Probes, RealityInbound, State, User,
};
use vpn_chain::{is_sub_token, reality_link, subscription_text};

/// Временная директория теста; удаляется при выходе.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "vpn-chain-users-{name}-{}-{unique}",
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

struct MockValidatorProvider;

impl ValidatorProvider for MockValidatorProvider {
    fn validator(&self, _binary: &Path) -> Box<dyn ConfigValidator> {
        Box::new(MockValidator)
    }
}

struct MockValidator;

impl ConfigValidator for MockValidator {
    fn validate(&self, _config_path: &Path) -> Result<(), String> {
        Ok(())
    }
}

/// Рестартер с общим счётчиком запусков.
struct MockRestarterProvider {
    calls: Arc<AtomicUsize>,
}

impl RestarterProvider for MockRestarterProvider {
    fn restarter(&self, _unit: &str) -> Box<dyn ServiceRestarter> {
        Box::new(RestarterCounter {
            calls: Arc::clone(&self.calls),
        })
    }
}

struct RestarterCounter {
    calls: Arc<AtomicUsize>,
}

impl ServiceRestarter for RestarterCounter {
    fn restart(&self) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Mock-раннер: записывает команды, чтобы видеть `awg setconf`.
#[derive(Default)]
struct MockRunner {
    commands: RefCell<Vec<String>>,
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        let mut line = program.to_string();
        for arg in args {
            line.push(' ');
            line.push_str(arg);
        }
        self.commands.borrow_mut().push(line);
        Ok(CommandOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
        self.run(program, args)
            .map(|_| ())
            .map_err(|error| error.to_string())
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

/// Состояние с AWG-входом и одной учёткой; ключи — валидный base64, чтобы
/// подписка могла вывести pbk через x25519.
fn base_state() -> State {
    let (reality_private, _) = vpn_chain::awg::generate_awg_keypair().expect("ключи reality");
    let (awg_private, _) = vpn_chain::awg::generate_awg_keypair().expect("ключи awg");
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: reality_private,
                short_ids: vec!["ab12".to_string()],
                dest: "127.0.0.1:8443".to_string(),
            },
            awg: Some(AwgInbound {
                private_key: awg_private,
                listen_port: 443,
                subnet: "10.9.0.0/24".parse().unwrap(),
                mtu: 1280,
                obfuscation: Default::default(),
            }),
            ru_egress_ip: None,
        },
        users: vec![User::new(
            1,
            "alice",
            "11111111-1111-1111-1111-111111111111",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "10.9.0.2".parse().unwrap(),
        )],
        exits: vec![],
        pins: vec![],
        custom_direct: vec![],
        custom_blocked: vec![],
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 3,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Direct,
        panel: Panel::default(),
    }
}

fn state_file(dir: &TempDir, state: &State) -> PathBuf {
    let mut state = state.clone();
    // Access-лог по умолчанию в /var/log/vpn-chain: в тестах (и в CI без root)
    // apply обязан создать каталог сам, поэтому уводим путь во временный.
    state.panel.access_log.path = dir.join("access.log");
    let path = dir.join("state.json");
    save_state(&path, &state).expect("запись состояния");
    path
}

fn load(path: &Path) -> State {
    State::from_json(&fs::read_to_string(path).expect("чтение состояния")).expect("state.json")
}

/// `vpn-chain user …` с mock-валидатором/рестартером и mock-раннером.
fn user_cli(
    state: &Path,
    args: &[&str],
    restarts: &Arc<AtomicUsize>,
    runner: &MockRunner,
) -> anyhow::Result<()> {
    let state_str = state.to_str().expect("путь в utf-8");
    let mut full = vec!["vpn-chain", "--state", state_str, "user"];
    full.extend(args.iter().copied());
    let cli = Cli::try_parse_from(&full).expect("разбор аргументов CLI");
    run_with_runner(
        cli,
        &MockValidatorProvider,
        &MockRestarterProvider {
            calls: Arc::clone(restarts),
        },
        runner,
    )
}

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("адрес из тестов корректен")
}

#[test]
fn user_add_generates_identity_and_next_address() {
    let dir = TempDir::new("add");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&state, &["add", "bob"], &restarts, &runner).expect("user add");

    let after = load(&state);
    assert_eq!(after.users.len(), 2);
    let bob = after.find_user("bob").expect("bob");
    assert_eq!(bob.id, 2);
    assert_eq!(bob.awg_address, ip("10.9.0.3"));
    assert_eq!(bob.reality_uuid.len(), 36);
    assert_eq!(bob.awg_public_key.len(), 44, "base64 публичный ключ");
    assert!(bob.enabled);
    assert_eq!(bob.sub_token, None);
    // без --config живой вход не трогается
    assert_eq!(restarts.load(Ordering::SeqCst), 0);
    assert!(runner.commands.borrow().is_empty());
}

#[test]
fn user_add_rejects_duplicate_name_and_keeps_state() {
    let dir = TempDir::new("dup");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    let error = user_cli(&state, &["add", "alice"], &restarts, &runner).unwrap_err();
    assert!(error.to_string().contains("уже существует"), "{error}");
    assert_eq!(load(&state).users.len(), 1);
}

#[test]
fn user_add_with_config_applies_xray_and_awg() {
    let dir = TempDir::new("apply");
    let state = state_file(&dir, &base_state());
    let config = dir.join("xray.json");
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(
        &state,
        &["add", "bob", "--config", config.to_str().unwrap()],
        &restarts,
        &runner,
    )
    .expect("user add с применением");

    assert_eq!(restarts.load(Ordering::SeqCst), 1, "xray перезапущен");
    let rendered = fs::read_to_string(&config).expect("конфиг записан");
    let bob = load(&state).find_user("bob").expect("bob").clone();
    assert!(rendered.contains(&bob.reality_uuid));
    assert!(rendered.contains("user-2-reality"));
    let commands = runner.commands.borrow();
    assert!(
        commands.iter().any(|line| line.contains("setconf")),
        "ожидан `awg setconf`: {commands:?}"
    );
}

#[test]
fn user_disable_and_enable_round_trip_keeps_identity() {
    let dir = TempDir::new("toggle");
    let state = state_file(&dir, &base_state());
    let config = dir.join("xray.json");
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();
    let before = load(&state).users[0].clone();

    user_cli(
        &state,
        &["disable", "alice", "--config", config.to_str().unwrap()],
        &restarts,
        &runner,
    )
    .expect("user disable");

    let disabled = load(&state).users[0].clone();
    assert!(!disabled.enabled);
    assert_eq!(disabled.reality_uuid, before.reality_uuid);
    let rendered = fs::read_to_string(&config).expect("конфиг");
    assert!(!rendered.contains(&before.reality_uuid));
    assert!(
        !vpn_chain::entrance_setconf(&load(&state))
            .unwrap()
            .contains(&before.awg_public_key),
        "отключённый пир не должен попасть в setconf"
    );

    user_cli(
        &state,
        &["enable", "1", "--config", config.to_str().unwrap()],
        &restarts,
        &runner,
    )
    .expect("user enable по id");
    assert_eq!(load(&state).users[0], before);
    let rendered = fs::read_to_string(&config).expect("конфиг");
    assert!(rendered.contains(&before.reality_uuid));
    assert!(
        vpn_chain::entrance_setconf(&load(&state))
            .unwrap()
            .contains(&before.awg_public_key),
        "включённый пир возвращается в setconf с тем же ключом"
    );
}

#[test]
fn user_rename_keeps_identity_and_subscription() {
    let dir = TempDir::new("rename");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&state, &["sub", "alice"], &restarts, &runner).expect("выпуск токена");
    let token = load(&state).users[0].sub_token.clone().expect("токен");

    user_cli(
        &state,
        &["rename", "alice", "Алиса Петровна"],
        &restarts,
        &runner,
    )
    .expect("rename");

    let after = load(&state);
    let renamed = after.find_user("Алиса Петровна").expect("новое имя");
    assert_eq!(renamed.id, 1);
    assert_eq!(renamed.reality_uuid, "11111111-1111-1111-1111-111111111111");
    assert_eq!(renamed.awg_address, ip("10.9.0.2"));
    assert_eq!(renamed.sub_token.as_deref(), Some(token.as_str()));
}

#[test]
fn user_sub_issues_stable_token_without_changing_identity() {
    let dir = TempDir::new("sub");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();
    let before = load(&state).users[0].clone();

    user_cli(&state, &["sub", "alice"], &restarts, &runner).expect("первый выпуск");
    let first = load(&state).users[0].sub_token.clone().expect("токен");
    assert!(is_sub_token(&first));

    user_cli(&state, &["sub", "alice"], &restarts, &runner).expect("повторный выпуск");
    assert_eq!(
        load(&state).users[0].sub_token.as_deref(),
        Some(first.as_str())
    );

    let state = load(&state);
    let mut identity_only = state.users[0].clone();
    identity_only.sub_token = before.sub_token.clone();
    assert_eq!(identity_only, before, "выпуск подписки не меняет identity");
    let text = subscription_text(&state, &state.users[0]).expect("подписка");
    assert!(text.contains("vless://11111111-1111-1111-1111-111111111111"));
    assert!(text.contains("flow=xtls-rprx-vision"));
    assert!(!text.contains(&state.entrance.reality.private_key));
    assert!(!text.contains(&state.entrance.awg.as_ref().expect("awg").private_key));
}

#[test]
fn user_token_reset_revokes_old_token() {
    let dir = TempDir::new("token-reset");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&state, &["sub", "alice"], &restarts, &runner).expect("токен выпущен");
    let old = load(&state).users[0].sub_token.clone().expect("токен");

    user_cli(&state, &["token-reset", "alice"], &restarts, &runner).expect("ротация");
    let after = load(&state);
    let new = after.users[0].sub_token.clone().expect("новый токен");
    assert_ne!(old, new);
    assert!(after.user_by_sub_token(&old).is_none());
    assert!(after.user_by_sub_token(&new).is_some());
}

#[test]
fn user_remove_drops_identity_and_subscription() {
    let dir = TempDir::new("remove");
    let state = state_file(&dir, &base_state());
    let config = dir.join("xray.json");
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&state, &["add", "bob"], &restarts, &runner).expect("add");
    user_cli(&state, &["sub", "bob"], &restarts, &runner).expect("sub");
    let token = load(&state)
        .find_user("bob")
        .expect("bob")
        .sub_token
        .clone();

    user_cli(
        &state,
        &["remove", "bob", "--config", config.to_str().unwrap()],
        &restarts,
        &runner,
    )
    .expect("remove с применением");

    let after = load(&state);
    assert_eq!(after.users.len(), 1);
    assert!(after
        .user_by_sub_token(&token.expect("токен был"))
        .is_none());
    assert_eq!(
        fs::read_to_string(&config)
            .expect("конфиг")
            .matches("\"email\"")
            .count(),
        1
    );
    assert_eq!(
        restarts.load(Ordering::SeqCst),
        1,
        "рестарт только у remove"
    );
}

#[test]
fn user_list_and_show_accept_name_or_id_and_reject_unknown() {
    let dir = TempDir::new("show");
    let state = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&state, &["list"], &restarts, &runner).expect("list");
    user_cli(&state, &["show", "1"], &restarts, &runner).expect("show по id");
    let error = user_cli(&state, &["show", "нет-такого"], &restarts, &runner).unwrap_err();
    assert!(error.to_string().contains("не найден"), "{error}");
}

#[test]
fn legacy_state_gains_users_without_changing_existing_keys() {
    // Миграция (5.1): state до M5 — без `enabled` и токена.
    let dir = TempDir::new("legacy");
    let mut state = base_state();
    state.users[0].sub_token = Some("deadbeef".repeat(4));
    state.panel.access_log.path = dir.join("access.log");
    let mut value = serde_json::to_value(&state).expect("json");
    let user = value["users"][0].as_object_mut().expect("user");
    user.remove("enabled");
    user.remove("sub_token");
    let path = dir.join("state.json");
    fs::write(&path, value.to_string()).expect("запись старого state");

    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();
    user_cli(&path, &["list"], &restarts, &runner).expect("user list на старом state");
    user_cli(&path, &["add", "bob"], &restarts, &runner).expect("user add на старом state");

    let after = load(&path);
    assert_eq!(after.users.len(), 2);
    assert!(after.users[0].enabled);
    assert_eq!(after.users[0].sub_token, None);
    assert_eq!(
        after.users[0].reality_uuid,
        "11111111-1111-1111-1111-111111111111"
    );
    assert_eq!(after.users[0].awg_address, ip("10.9.0.2"));

    let link = reality_link(&after, &after.users[0]).expect("ссылка");
    let parsed = parse_vless(&link).expect("round-trip ссылки");
    match parsed {
        vpn_chain::parsers::VlessPath::Reality(reality) => {
            assert_eq!(reality.uuid, "11111111-1111-1111-1111-111111111111");
            assert_eq!(reality.address, "vpn.example.org");
            assert_eq!(reality.port, 443);
            assert_eq!(reality.server_name, "vpn.example.org");
            assert_eq!(reality.short_id, "ab12");
            assert_eq!(reality.flow.as_deref(), Some("xtls-rprx-vision"));
        }
        other => panic!("ожидался reality-путь, получен {other:?}"),
    }
}

#[test]
fn user_add_rejects_when_awg_entrance_missing() {
    let dir = TempDir::new("no-awg");
    let mut state = base_state();
    state.entrance.awg = None;
    state.users.clear();
    let path = state_file(&dir, &state);
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    let error = user_cli(&path, &["add", "bob"], &restarts, &runner).unwrap_err();
    assert!(
        error.to_string().contains("entrance.awg"),
        "про awg-вход: {error}"
    );
    assert_eq!(load(&path).users.len(), 0);
}

#[test]
fn user_add_failure_leaves_state_untouched() {
    // Клиентский конфиг собирается до записи состояния: ошибка ключей не
    // должна оставлять «добавленного, но не выданного» пользователя.
    let dir = TempDir::new("atomic");
    let mut state = base_state();
    state.entrance.awg.as_mut().expect("awg").private_key = "не-ключ".to_string();
    let path = state_file(&dir, &state);
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    let error = user_cli(&path, &["add", "bob"], &restarts, &runner).unwrap_err();
    assert!(
        error.to_string().contains("клиентский AWG-конфиг"),
        "{error}"
    );
    assert_eq!(load(&path).users.len(), 1, "состояние не изменилось");
}

#[test]
fn user_sub_still_links_when_awg_broken() {
    // Подписка деградирует: ссылка Reality остаётся, AWG-блок — с пометкой.
    let dir = TempDir::new("degrade");
    let mut state = base_state();
    state.entrance.awg.as_mut().expect("awg").private_key = "не-ключ".to_string();
    let path = state_file(&dir, &state);
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(&path, &["sub", "alice", "--print"], &restarts, &runner)
        .expect("подписка собирается с битым AWG-ключом");
    let state = load(&path);
    let text = subscription_text(&state, &state.users[0]).expect("подписка");
    assert!(text.contains("vless://11111111-1111-1111-1111-111111111111"));
    assert!(text.contains("параметры входа не выданы"));
    assert!(is_sub_token(
        state.users[0].sub_token.as_deref().expect("токен")
    ));
}

#[test]
fn user_add_accepts_client_side_public_key() {
    let dir = TempDir::new("client-key");
    let path = state_file(&dir, &base_state());
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();
    let (_, public) = vpn_chain::awg::generate_awg_keypair().expect("пара клиента");

    user_cli(
        &path,
        &["add", "carol", "--public-key", &public],
        &restarts,
        &runner,
    )
    .expect("add с ключом клиента");

    let carol = load(&path).find_user("carol").expect("carol").clone();
    assert_eq!(carol.awg_public_key, public);
}

#[test]
fn user_add_writes_client_config_with_private_key_when_generated() {
    let dir = TempDir::new("awg-out");
    let path = state_file(&dir, &base_state());
    let out = dir.join("bob.conf");
    let restarts = Arc::new(AtomicUsize::new(0));
    let runner = MockRunner::default();

    user_cli(
        &path,
        &["add", "bob", "--awg-out", out.to_str().unwrap()],
        &restarts,
        &runner,
    )
    .expect("add с конфиг-файлом");

    let config = fs::read_to_string(&out).expect("конфиг клиента");
    let bob = load(&path).find_user("bob").expect("bob").clone();
    assert!(config.contains("[Interface]"));
    let client_private = config
        .lines()
        .find_map(|line| line.strip_prefix("PrivateKey = "))
        .expect("приватный ключ клиента в конфиге");
    assert_eq!(
        vpn_chain::awg::x25519_public(client_private).expect("публичный ключ"),
        bob.awg_public_key,
        "конфиг выдан под тот ключ, что лёг в state"
    );
    // серверный ключ входа — второй публичный ключ в конфиге
    let server_public =
        vpn_chain::awg::x25519_public(&load(&path).entrance.awg.unwrap().private_key).unwrap();
    assert!(config.contains(&format!("PublicKey = {server_public}")));
    // приватный ключ клиента — только в файле, в state его нет
    assert!(!fs::read_to_string(&path)
        .expect("state")
        .contains("PrivateKey = "));

    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(&out).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "файл с приватным ключом — 0600");
}
