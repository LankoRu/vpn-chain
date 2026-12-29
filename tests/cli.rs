//! Интеграционные тесты CLI (задача 6.1): команды `init`, `render`, `exit
//! add/remove/list/show` поверх временного состояния.
//!
//! Валидатор конфига и рестартер сервиса — mock-объекты: реальный xray и
//! systemd в тестах не участвуют.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use clap::Parser;
use vpn_chain::apply::{ConfigValidator, ServiceRestarter};
use vpn_chain::cli::{run, Cli, Command, ExitCommand, RestarterProvider, ValidatorProvider};

const REALITY_LINK: &str = include_str!("fixtures/vless-reality.txt");
const XHTTP_LINK: &str = include_str!("fixtures/vless-xhttp.txt");
const AWG_CONF: &str = include_str!("fixtures/awg.conf");
const VPN_LINK: &str = include_str!("fixtures/vpn-link.txt");

/// Временная директория теста; удаляется при выходе.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "vpn-chain-cli-{name}-{}-{unique}",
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

/// Mock-валидатор: всегда успешен.
struct MockValidator;

impl ConfigValidator for MockValidator {
    fn validate(&self, _config_path: &Path) -> Result<(), String> {
        Ok(())
    }
}

/// Фабрика mock-валидатора.
struct MockValidatorProvider;

impl ValidatorProvider for MockValidatorProvider {
    fn validator(&self, _binary: &Path) -> Box<dyn ConfigValidator> {
        Box::new(MockValidator)
    }
}

/// Фабрика mock-рестартера с общим счётчиком.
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

/// Рестартер, инкрементирующий общий счётчик.
struct RestarterCounter {
    calls: Arc<AtomicUsize>,
}

impl ServiceRestarter for RestarterCounter {
    fn restart(&self) -> Result<(), String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Выполняет CLI-команду с mock-портами.
fn run_cli(args: &[&str], restarts: &Arc<AtomicUsize>) -> anyhow::Result<()> {
    let cli = Cli::try_parse_from(args).expect("разбор аргументов CLI");
    run(
        cli,
        &MockValidatorProvider,
        &MockRestarterProvider {
            calls: Arc::clone(restarts),
        },
    )
}

/// Создаёт начальное состояние через CLI.
fn init_state(dir: &TempDir) -> PathBuf {
    let state = dir.join("state.json");
    let restarts = Arc::new(AtomicUsize::new(0));
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "init",
            "--domain",
            "vpn.example.org",
            "--private-key",
            "entrance-private-key",
        ],
        &restarts,
    )
    .expect("команда init");
    // Access-лог по умолчанию пишется в /var/log/vpn-chain — в тестах (CI без
    // root) перенаправляем его в каталог теста: apply обязан создать каталог,
    // а не падать на чужих путях.
    redirect_access_log(&state, &dir.join("access.log"));
    state
}

/// Менядет путь access-лога в state.json на переданный.
fn redirect_access_log(state: &Path, path: &Path) {
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(state).unwrap()).unwrap();
    value["panel"]["access_log"]["path"] = path.display().to_string().into();
    fs::write(state, serde_json::to_string_pretty(&value).unwrap()).unwrap();
}

#[test]
fn init_creates_state_file() {
    let dir = TempDir::new("init");
    let state = init_state(&dir);
    assert!(state.exists());

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(decoded.entrance.domain, "vpn.example.org");
    assert!(decoded.exits.is_empty());
}

#[test]
fn init_refuses_to_overwrite_existing_state() {
    let dir = TempDir::new("init-twice");
    let state = init_state(&dir);
    let before = fs::read_to_string(&state).unwrap();

    let restarts = Arc::new(AtomicUsize::new(0));
    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "init",
            "--domain",
            "other.example.org",
            "--private-key",
            "key",
        ],
        &restarts,
    )
    .unwrap_err();
    assert!(error.to_string().contains("уже существует"));
    assert_eq!(fs::read_to_string(&state).unwrap(), before);
}

#[test]
fn exit_add_list_show_and_remove() {
    let dir = TempDir::new("exit");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--vless",
            REALITY_LINK,
        ],
        &restarts,
    )
    .expect("exit add");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(decoded.exits.len(), 1);
    let exit = &decoded.exits[0];
    assert_eq!(exit.name, "se");
    assert_eq!(exit.fwmark, 0x100);
    assert!(exit.reality.is_some());
    assert!(exit.awg.is_none());

    // Второй выход получает следующий свободный fwmark.
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "nl",
            "--awg",
            VPN_LINK,
        ],
        &restarts,
    )
    .expect("exit add nl");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(decoded.exits.len(), 2);
    assert_eq!(decoded.exits[1].fwmark, 0x101);
    assert!(decoded.exits[1].awg.is_some());

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "show",
            "se",
        ],
        &restarts,
    )
    .expect("exit show");

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "list",
        ],
        &restarts,
    )
    .expect("exit list");

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "remove",
            "nl",
        ],
        &restarts,
    )
    .expect("exit remove");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(decoded.exits.len(), 1);
    assert_eq!(decoded.exits[0].name, "se");
}

#[test]
fn exit_add_without_paths_fails() {
    let dir = TempDir::new("exit-no-paths");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
        ],
        &restarts,
    )
    .unwrap_err();
    assert!(error.to_string().contains("ни один путь"));
}

#[test]
fn recover_pause_status_resume_roundtrip() {
    let dir = TempDir::new("recover-pause");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));
    let st = state.to_str().unwrap().to_string();
    let run = |sub: &str| -> Vec<String> {
        vec![
            "vpn-chain".to_string(),
            "--state".to_string(),
            st.clone(),
            "recover".to_string(),
            sub.to_string(),
        ]
    };
    fn to_args(v: &[String]) -> Vec<&str> {
        v.iter().map(String::as_str).collect()
    }
    let a = run("pause");
    run_cli(&to_args(&a), &restarts).expect("pause");
    assert!(dir.join("recover.pause").exists());
    let a = run("status");
    run_cli(&to_args(&a), &restarts).expect("status на пустом файле ок");
    let a = run("resume");
    run_cli(&to_args(&a), &restarts).expect("resume");
    assert!(!dir.join("recover.pause").exists());
    run_cli(&to_args(&a), &restarts).expect("повторный resume идемпотентен");
}

#[test]
fn recover_dry_run_once_writes_file_without_rotations() {
    let dir = TempDir::new("recover-dry");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));
    let base = || -> Vec<String> {
        vec![
            "vpn-chain".to_string(),
            "--state".to_string(),
            state.to_str().unwrap().to_string(),
            "recover".to_string(),
            "run".to_string(),
            "--once".to_string(),
            "--dry-run".to_string(),
            "--config".to_string(),
            dir.join("xray.json").to_str().unwrap().to_string(),
        ]
    };
    let owned = base();
    let args: Vec<&str> = owned.iter().map(String::as_str).collect();
    run_cli(&args, &restarts).expect("dry-run цикл");
    let file = dir.join("recover.json");
    assert!(file.exists(), "recover.json записан");
    assert!(fs::read_to_string(&file).unwrap().contains("exits"));
    assert_eq!(restarts.load(Ordering::SeqCst), 0);
    // пауза полностью глушит цикл
    let pause_args = [
        "vpn-chain",
        "--state",
        state.to_str().unwrap(),
        "recover",
        "pause",
    ];
    run_cli(&pause_args, &restarts).unwrap();
    fs::remove_file(&file).unwrap();
    run_cli(&args, &restarts).unwrap();
    assert!(!file.exists(), "на паузе recover.json не пишется");
}

#[test]
fn fallback_run_once_is_smoke_safe_without_xray() {
    let dir = TempDir::new("fallback-once");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));
    let result = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "fallback",
            "run",
            "--once",
            "--xray",
            "/nonexistent-xray-binary",
        ],
        &restarts,
    );
    // нет xray и SOCKS: пробы падают, override не выставить — но и падать нечем.
    result.expect("fallback run --once завершается без паники");
    assert_eq!(restarts.load(Ordering::SeqCst), 0);
}

#[test]
fn exit_add_premium_from_stdin_does_not_log_secrets_or_write_on_error() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

    let dir = TempDir::new("premium-stdin");
    let state = init_state(&dir);
    let original = fs::read(&state).unwrap();
    let mut profile = serde_json::json!({"containers": [{"container":"amnezia-awg", "awg": {
        "last_config": {"config":AWG_CONF}
    }}]});
    let test = |profile: &serde_json::Value| {
        let link = format!("vpn://{}", URL_SAFE_NO_PAD.encode(profile.to_string()));
        let mut child = ProcessCommand::new(env!("CARGO_BIN_EXE_vpn-chain"))
            .arg("--state")
            .arg(&state)
            .args(["exit", "add", "premium", "--force", "awg", "--awg", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{link}").unwrap();
        let output = child.wait_with_output().unwrap();
        for stream in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(stream);
            assert!(!text.contains("vpn://ey"));
            assert!(!text.contains(&link));
            assert!(!text.contains("test-secret-value"));
        }
        output
    };
    let config = &mut profile["containers"][0]["awg"]["last_config"]["config"];
    *config = "[Interface]\n[test-secret-value]".into();
    assert!(!test(&profile).status.success());
    assert_eq!(fs::read(&state).unwrap(), original);

    profile["containers"][0]["awg"]["last_config"]["config"] = AWG_CONF.into();
    assert!(test(&profile).status.success());
    let decoded = vpn_chain::cli::load_state(&state).unwrap();
    assert_eq!(decoded.exits[0].name, "premium");
    assert_eq!(
        decoded.exits[0].awg,
        Some(vpn_chain::parsers::parse_awg_conf(AWG_CONF).unwrap())
    );
}

#[test]
fn exit_add_from_awg_conf_file() {
    let dir = TempDir::new("exit-awg-conf");
    let state = init_state(&dir);
    let conf = dir.join("awg.conf");
    fs::write(&conf, AWG_CONF).unwrap();
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--awg",
            conf.to_str().unwrap(),
            "--force",
            "awg",
        ],
        &restarts,
    )
    .expect("exit add awg");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    let awg = decoded.exits[0].awg.as_ref().unwrap();
    assert_eq!(awg.endpoint_host, "exit.example.net");
    assert_eq!(awg.obfuscation.get("Jc").map(String::as_str), Some("4"));
}

#[test]
fn exit_add_accepts_reality_xhttp_and_awg_together() {
    let dir = TempDir::new("exit-all-paths");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    // Форма команды, которую печатает `vpn-chain provision exit`.
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--fwmark",
            "256",
            "--vless",
            REALITY_LINK,
            "--vless",
            XHTTP_LINK,
            "--awg",
            VPN_LINK,
        ],
        &restarts,
    )
    .expect("exit add со всеми путями");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    let exit = &decoded.exits[0];
    assert_eq!(exit.fwmark, 256);
    assert!(exit.reality.is_some());
    assert!(exit.xhttp.is_some());
    assert!(exit.awg.is_some());
    assert_eq!(
        exit.reality.as_ref().unwrap().flow.as_deref(),
        Some("xtls-rprx-vision")
    );
}

#[test]
fn exit_add_rejects_duplicate_reality_links() {
    let dir = TempDir::new("exit-dup-reality");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--vless",
            REALITY_LINK,
            "--vless",
            REALITY_LINK,
        ],
        &restarts,
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("больше одной Reality"),
        "ошибка: {error}"
    );
}

#[test]
fn exit_add_xhttp_reality_link_detects_reality_params() {
    let dir = TempDir::new("exit-xhttp-reality");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));
    let link = "vless://22222222-2222-2222-2222-222222222222@se.example.net:443?encryption=none&security=reality&sni=www.twitch.tv&fp=chrome&pbk=REALITY_PUB&sid=ab12&type=xhttp&path=%2Fvpn-chain-xhttp&mode=auto#vpn-chain-xhttp";

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--vless",
            link,
        ],
        &restarts,
    )
    .expect("exit add xhttp reality");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    let xhttp = decoded.exits[0].xhttp.as_ref().expect("xhttp путь");
    assert_eq!(xhttp.public_key.as_deref(), Some("REALITY_PUB"));
    assert_eq!(xhttp.short_id, "ab12");
    assert_eq!(xhttp.server_name, "www.twitch.tv");
    assert_eq!(xhttp.path, "/vpn-chain-xhttp");
}

#[test]
fn exit_add_xhttp_link_detects_transport() {
    let dir = TempDir::new("exit-xhttp");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "nl",
            "--vless",
            XHTTP_LINK,
        ],
        &restarts,
    )
    .expect("exit add xhttp");

    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert!(decoded.exits[0].xhttp.is_some());
    assert!(decoded.exits[0].reality.is_none());
}

#[test]
fn exit_remove_unknown_exit_fails() {
    let dir = TempDir::new("exit-missing");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "remove",
            "nl",
        ],
        &restarts,
    )
    .unwrap_err();
    assert!(error.to_string().contains("не найден"));
}

#[test]
fn exit_add_with_non_ascii_awg_path_fails_with_clear_error() {
    let dir = TempDir::new("exit-awg-non-ascii");
    let state = init_state(&dir);
    let missing = dir.join("ф.conf");
    let restarts = Arc::new(AtomicUsize::new(0));

    // Не-ASCII путь не должен ронять процесс: только понятная ошибка чтения.
    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--awg",
            missing.to_str().unwrap(),
        ],
        &restarts,
    )
    .unwrap_err();
    let message = format!("{error:#}");
    assert!(
        message.contains("чтение конфига AmneziaWG"),
        "неожиданная ошибка: {message}"
    );
    // Неудачный add не меняет состояние.
    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert!(decoded.exits.is_empty());
}

#[test]
fn state_is_written_atomically_without_temp_leftovers() {
    let dir = TempDir::new("state-atomic");
    let state = init_state(&dir);
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--vless",
            REALITY_LINK,
        ],
        &restarts,
    )
    .expect("exit add");

    let leftovers: Vec<String> = fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".tmp."))
        .collect();
    assert!(
        leftovers.is_empty(),
        "временные файлы состояния остались: {leftovers:?}"
    );

    // Состояние записано целиком и разбирается.
    let decoded = vpn_chain::state::State::from_json(&fs::read_to_string(&state).unwrap()).unwrap();
    assert_eq!(decoded.exits.len(), 1);
}

#[test]
fn render_applies_config_and_restarts_service() {
    let dir = TempDir::new("render");
    let state = init_state(&dir);
    let config = dir.join("xray.json");
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "exit",
            "add",
            "se",
            "--vless",
            REALITY_LINK,
        ],
        &restarts,
    )
    .expect("exit add");

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "render",
            "--config",
            config.to_str().unwrap(),
            "--unit",
            "xray",
        ],
        &restarts,
    )
    .expect("render");

    assert!(config.exists());
    let rendered: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&config).unwrap()).unwrap();
    assert_eq!(rendered["inbounds"][0]["tag"], "reality-in");
    assert_eq!(restarts.load(Ordering::SeqCst), 1);

    // Повторный render с тем же состоянием: конфиг не меняется, рестарта нет.
    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "render",
            "--config",
            config.to_str().unwrap(),
            "--unit",
            "xray",
        ],
        &restarts,
    )
    .expect("render повторно");
    assert_eq!(restarts.load(Ordering::SeqCst), 1);
}

#[test]
fn render_uses_lists_file() {
    let dir = TempDir::new("render-lists");
    let state = init_state(&dir);
    let config = dir.join("xray.json");
    let lists = dir.join("lists.json");
    fs::write(
        &lists,
        r#"{"blocked_domains":["blocked.example"],"ru_domains":["ru.example"]}"#,
    )
    .unwrap();
    let restarts = Arc::new(AtomicUsize::new(0));

    run_cli(
        &[
            "vpn-chain",
            "--state",
            state.to_str().unwrap(),
            "render",
            "--config",
            config.to_str().unwrap(),
            "--unit",
            "xray",
            "--lists",
            lists.to_str().unwrap(),
        ],
        &restarts,
    )
    .expect("render со списками");

    let text = fs::read_to_string(&config).unwrap();
    assert!(text.contains("blocked.example"));
    assert!(text.contains("ru.example"));
}

#[test]
fn render_without_state_file_fails() {
    let dir = TempDir::new("render-no-state");
    let config = dir.join("xray.json");
    let restarts = Arc::new(AtomicUsize::new(0));

    let error = run_cli(
        &[
            "vpn-chain",
            "--state",
            dir.join("missing.json").to_str().unwrap(),
            "render",
            "--config",
            config.to_str().unwrap(),
            "--unit",
            "xray",
        ],
        &restarts,
    )
    .unwrap_err();
    assert!(error.to_string().contains("чтение состояния"));
    assert!(!config.exists());
}

#[test]
fn cli_parses_render_flags() {
    let cli = Cli::try_parse_from([
        "vpn-chain",
        "--state",
        "/tmp/state.json",
        "render",
        "--config",
        "/tmp/xray.json",
        "--unit",
        "xray",
    ])
    .unwrap();
    assert_eq!(cli.state, PathBuf::from("/tmp/state.json"));
    assert!(matches!(
        cli.command,
        Command::Render {
            config,
            unit,
            ..
        } if config == Path::new("/tmp/xray.json") && unit == "xray"
    ));
}

#[test]
fn cli_parses_exit_add_flags() {
    let cli = Cli::try_parse_from([
        "vpn-chain",
        "exit",
        "add",
        "se",
        "--fwmark",
        "256",
        "--force",
        "reality",
        "--vless",
        REALITY_LINK,
    ])
    .unwrap();
    assert!(matches!(
        cli.command,
        Command::Exit {
            command: ExitCommand::Add { name, fwmark, .. }
        } if name == "se" && fwmark == Some(256)
    ));
}
