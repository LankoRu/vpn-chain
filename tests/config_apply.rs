//! Интеграционные тесты применения конфига (specs/config-apply): успешный
//! путь, отказ валидации без замены/рестарта, идемпотентность. Валидатор и
//! рестартер — mock-объекты, файловая система — временная директория.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};

use vpn_chain::apply::{
    apply, ApplyError, ApplyOutcome, ConfigValidator, ServiceRestarter, XrayTestValidator,
};
use vpn_chain::render::{render, Lists};
use vpn_chain::state::{
    AwgInbound, DefaultRoute, Entrance, Exit, ForceMode, Panel, Probes, RealityInbound,
    RealityPath, State, User,
};

fn sample_state() -> State {
    let mut state = sample_state_with_default_log();
    // Access-лог по умолчанию пишется в /var/log/vpn-chain — в тестах (CI без
    // root) уводим его во временный каталог. Суффикс уникальный: параллельные
    // тесты не удаляют каталог друг друга (temp_dir делает remove_dir_all).
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    state.panel.access_log.path = temp_dir(&format!("access-{n}")).join("access.log");
    state
}

fn sample_state_with_default_log() -> State {
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                short_ids: vec!["ab12".to_string()],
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
            awg_public_key: "user-awg-public-key".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }],
        exits: vec![Exit {
            name: "se".to_string(),
            fwmark: 0x100,
            force: ForceMode::Reality,
            reality: Some(RealityPath {
                address: "se.example.net".to_string(),
                port: 443,
                uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                server_name: "www.example.com".to_string(),
                public_key: "reality-public-key".to_string(),
                short_id: "ab12".to_string(),
                fingerprint: "chrome".to_string(),
                flow: Some("xtls-rprx-vision".to_string()),
            }),
            xhttp: None,
            awg: None,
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

fn lists() -> Lists {
    Lists::default()
}

/// Временная директория, уникальная для теста (параллельные тесты не мешают).
fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vpn-chain-apply-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Оставшиеся файлы в директории: временные файлы не должны утекать.
fn dir_entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

struct MockValidator {
    fail: bool,
    calls: RefCell<Vec<PathBuf>>,
}

impl MockValidator {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.borrow().len()
    }
}

impl ConfigValidator for MockValidator {
    fn validate(&self, config_path: &Path) -> Result<(), String> {
        self.calls.borrow_mut().push(config_path.to_path_buf());
        if self.fail {
            Err("тест: конфиг невалиден".to_string())
        } else {
            Ok(())
        }
    }
}

struct MockRestarter {
    fail: bool,
    calls: Cell<u32>,
}

impl MockRestarter {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            calls: Cell::new(0),
        }
    }

    fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl ServiceRestarter for MockRestarter {
    fn restart(&self) -> Result<(), String> {
        self.calls.set(self.calls.get() + 1);
        if self.fail {
            Err("тест: рестарт не удался".to_string())
        } else {
            Ok(())
        }
    }
}

#[test]
fn successful_apply_replaces_config_and_restarts() {
    let dir = temp_dir("success");
    let target = dir.join("xray.json");
    let validator = MockValidator::new(false);
    let restarter = MockRestarter::new(false);
    let state = sample_state();

    let outcome = apply(&state, &lists(), &target, &validator, &restarter).unwrap();

    assert_eq!(outcome, ApplyOutcome::Applied);
    // Целевой конфиг побайтово равен рендеру.
    let applied = std::fs::read_to_string(&target).unwrap();
    assert_eq!(applied, render(&state, &lists()).unwrap());
    // Валидатор получил временный конфиг, рестарт выполнен ровно один раз.
    assert_eq!(validator.calls(), 1);
    assert_eq!(restarter.calls(), 1);
    // Временный файл после rename исчез, в директории только целевой конфиг.
    assert_eq!(dir_entries(&dir), vec!["xray.json".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn validation_failure_keeps_config_and_skips_restart() {
    let dir = temp_dir("invalid");
    let target = dir.join("xray.json");
    std::fs::write(&target, "рабочий конфиг").unwrap();
    let validator = MockValidator::new(true);
    let restarter = MockRestarter::new(false);

    let error = apply(&sample_state(), &lists(), &target, &validator, &restarter).unwrap_err();

    assert!(matches!(error, ApplyError::Validation(_)));
    // Старый конфиг не тронут, рестарта не было.
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "рабочий конфиг");
    assert_eq!(restarter.calls(), 0);
    // Валидатор видел ровно один временный файл, после сбоя он удалён.
    assert_eq!(validator.calls(), 1);
    assert_eq!(dir_entries(&dir), vec!["xray.json".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repeated_apply_of_identical_state_does_not_restart() {
    let dir = temp_dir("idempotent");
    let target = dir.join("xray.json");
    let state = sample_state();

    let first_validator = MockValidator::new(false);
    let first_restarter = MockRestarter::new(false);
    let first = apply(
        &state,
        &lists(),
        &target,
        &first_validator,
        &first_restarter,
    )
    .unwrap();
    assert_eq!(first, ApplyOutcome::Applied);
    assert_eq!(first_restarter.calls(), 1);

    // Повторное применение того же состояния: замена и рестарт не выполняются.
    let second_validator = MockValidator::new(false);
    let second_restarter = MockRestarter::new(false);
    let second = apply(
        &state,
        &lists(),
        &target,
        &second_validator,
        &second_restarter,
    )
    .unwrap();
    assert_eq!(second, ApplyOutcome::Unchanged);
    assert_eq!(second_restarter.calls(), 0);
    assert_eq!(second_validator.calls(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_state_touches_nothing() {
    let dir = temp_dir("bad-state");
    let target = dir.join("xray.json");
    std::fs::write(&target, "рабочий конфиг").unwrap();
    let validator = MockValidator::new(false);
    let restarter = MockRestarter::new(false);

    let mut state = sample_state();
    state.exits[0].fwmark = 1; // зарезервированная марка tproxy

    let error = apply(&state, &lists(), &target, &validator, &restarter).unwrap_err();

    assert!(matches!(error, ApplyError::Render(_)));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "рабочий конфиг");
    assert_eq!(validator.calls(), 0);
    assert_eq!(restarter.calls(), 0);
    assert_eq!(dir_entries(&dir), vec!["xray.json".to_string()]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Xray печатает причину отказа в stdout; валидатор обязан донести её до
/// пользователя, а не только (возможно пустой) stderr.
#[cfg(unix)]
#[test]
fn xray_validator_includes_stdout_in_failure() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("validator-stdout");
    let binary = dir.join("fake-xray");
    std::fs::write(
        &binary,
        "#!/bin/sh\necho 'Failed to start: test reason on stdout'\nexit 23\n",
    )
    .unwrap();
    std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();

    let validator = XrayTestValidator { binary };
    let error = validator.validate(&dir.join("xray.json")).unwrap_err();

    assert!(
        error.contains("Failed to start: test reason on stdout"),
        "в ошибке нет stdout xray: {error}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restart_failure_is_returned_after_replace() {
    let dir = temp_dir("restart-fail");
    let target = dir.join("xray.json");
    let validator = MockValidator::new(false);
    let restarter = MockRestarter::new(true);

    let error = apply(&sample_state(), &lists(), &target, &validator, &restarter).unwrap_err();

    assert!(matches!(error, ApplyError::Restart(_)));
    // Конфиг уже заменён (замена атомарна и произошла до рестарта).
    assert!(target.exists());
    assert_eq!(restarter.calls(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Xray открывает access-лог при старте и падает без каталога, поэтому apply
/// обязан создать каталог логов до валидации и рестарта.
#[test]
fn apply_creates_missing_access_log_dir() {
    let dir = temp_dir("logdir");
    let target = dir.join("xray.json");
    let mut state = sample_state_with_default_log();
    state.panel.access_log.path = dir.join("logs").join("access.log");
    let _ = std::fs::remove_dir_all(dir.join("logs"));
    assert!(!dir.join("logs").exists());

    let validator = MockValidator::new(false);
    let restarter = MockRestarter::new(false);
    let outcome = apply(&state, &lists(), &target, &validator, &restarter).unwrap();

    assert_eq!(outcome, ApplyOutcome::Applied);
    assert!(dir.join("logs/access.log").parent().unwrap().exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(dir.join("logs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Выключенный access-лог: каталог не создаётся, рестарт не зависит от него.
#[test]
fn apply_skips_access_log_dir_when_disabled() {
    let dir = temp_dir("logdir-off");
    let target = dir.join("xray.json");
    let mut state = sample_state_with_default_log();
    state.panel.access_log.enabled = false;
    state.panel.access_log.path = dir.join("logs2").join("access.log");

    let validator = MockValidator::new(false);
    let restarter = MockRestarter::new(false);
    apply(&state, &lists(), &target, &validator, &restarter).unwrap();

    assert!(!dir.join("logs2").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
