//! Интеграционная проверка рендера: матрица состояний рендерится
//! детерминированно; при наличии локального бинаря Xray каждый рендер
//! дополнительно проходит `xray run -test`.
//!
//! Бинарь ищется в переменной окружения `VPN_CHAIN_XRAY_BIN`, затем `xray`
//! в PATH. Если бинарь недоступен, проверка -test пропускается (юнит-тесты
//! структуры и порядка остаются обязательными).

use std::path::PathBuf;
use std::process::Command;

use vpn_chain::render::{render, Lists};
use vpn_chain::state::{
    AccessLog, AwgInbound, AwgPath, DefaultRoute, Entrance, Exit, ForceMode, Panel, Pin, Probes,
    RealityInbound, RealityPath, State, User, XhttpPath,
};

fn reality_path(host: &str) -> RealityPath {
    RealityPath {
        address: host.to_string(),
        port: 443,
        uuid: "11111111-1111-1111-1111-111111111111".to_string(),
        server_name: "www.example.com".to_string(),
        public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        short_id: "ab12".to_string(),
        fingerprint: "chrome".to_string(),
        flow: Some("xtls-rprx-vision".to_string()),
    }
}

fn xhttp_path(host: &str) -> XhttpPath {
    XhttpPath {
        address: host.to_string(),
        port: 8443,
        uuid: "22222222-2222-2222-2222-222222222222".to_string(),
        server_name: "cdn.example.com".to_string(),
        path: "/xhttp".to_string(),
        mode: "auto".to_string(),
        host: "cdn.example.com".to_string(),
        fingerprint: "chrome".to_string(),
        public_key: None,
        short_id: String::new(),
    }
}

fn awg_path(host: &str) -> AwgPath {
    AwgPath {
        endpoint_host: host.to_string(),
        endpoint_port: 51820,
        private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
        peer_public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
        preshared_key: None,
        address: vec!["10.8.1.2/32".parse().unwrap()],
        dns: vec![],
        mtu: Some(1280),
        allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
        keepalive: Some(25.into()),
        obfuscation: Default::default(),
    }
}

fn base_state() -> State {
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                short_ids: vec!["ab12".to_string(), "".to_string()],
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
            reality_uuid: "33333333-3333-3333-3333-333333333333".to_string(),
            awg_public_key: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }],
        exits: vec![],
        pins: vec![],
        custom_direct: vec![],
        custom_blocked: vec![],
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 3,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Balancer,
        panel: Panel {
            // Матрица проверяет роутинг/балансировку; access-лог с путём по
            // умолчанию (/var/log/vpn-chain) открылся бы только под root —
            // xray run -test открывает файл лога. Включённый вариант покрыт
            // отдельным тестом access_log_config_passes_xray_test.
            access_log: AccessLog {
                enabled: false,
                ..AccessLog::default()
            },
            ..Panel::default()
        },
    }
}

fn full_exit(name: &str, fwmark: u32) -> Exit {
    Exit {
        name: name.to_string(),
        fwmark,
        force: ForceMode::Auto,
        reality: Some(reality_path(&format!("{name}.example.net"))),
        xhttp: Some(xhttp_path(&format!("{name}.example.net"))),
        awg: Some(awg_path(&format!("{name}.example.net"))),
        path_order: None,
    }
}

fn lists() -> Lists {
    Lists {
        blocked_domains: vec!["blocked.example.net".to_string(), "t.me".to_string()],
        blocked_subnets: vec!["203.0.113.0/24".parse().unwrap()],
        ru_domains: vec!["ru-service.example.net".to_string()],
        ru_subnets: vec!["198.51.100.0/24".parse().unwrap()],
    }
}

/// Матрица вариантов: наборы выходов/путей/пинов/force/егресс/default.
fn matrix() -> Vec<(&'static str, State)> {
    let mut cases = Vec::new();

    let mut full = base_state();
    full.exits = vec![full_exit("se", 0x100), full_exit("nl", 0x101)];
    full.pins = vec![Pin {
        domain: "pinned.example.org".to_string(),
        exit: "se".to_string(),
    }];
    full.custom_direct = vec!["direct.example.org".to_string()];
    full.custom_blocked = vec!["blocked.example.org".to_string()];
    cases.push(("два выхода, все пути, пин", full));

    let mut reality_only = base_state();
    reality_only.exits = vec![Exit {
        name: "se".to_string(),
        fwmark: 0x100,
        force: ForceMode::Reality,
        reality: Some(reality_path("se.example.net")),
        xhttp: None,
        awg: None,
        path_order: None,
    }];
    cases.push(("один выход, только reality, force", reality_only));

    let mut forced_xhttp = base_state();
    forced_xhttp.exits = vec![full_exit("se", 0x100)];
    forced_xhttp.exits[0].force = ForceMode::Xhttp;
    cases.push(("все пути, force=xhttp", forced_xhttp));

    let mut egress = base_state();
    egress.exits = vec![full_exit("se", 0x100)];
    egress.entrance.ru_egress_ip = Some("192.0.2.10".parse().unwrap());
    cases.push(("задан ru_egress_ip", egress));

    let mut direct_default = base_state();
    direct_default.exits = vec![full_exit("se", 0x100)];
    direct_default.default_route = DefaultRoute::Direct;
    cases.push(("default=direct", direct_default));

    let mut awg_only = base_state();
    awg_only.exits = vec![Exit {
        name: "se".to_string(),
        fwmark: 0x100,
        force: ForceMode::Awg,
        reality: None,
        xhttp: None,
        awg: Some(awg_path("se.example.net")),
        path_order: None,
    }];
    cases.push(("один выход, только awg, force", awg_only));

    let mut xhttp_only = base_state();
    xhttp_only.exits = vec![Exit {
        name: "nl".to_string(),
        fwmark: 0x100,
        force: ForceMode::Auto,
        reality: None,
        xhttp: Some(xhttp_path("nl.example.net")),
        awg: None,
        path_order: None,
    }];
    xhttp_only.pins = vec![Pin {
        domain: "pinned.example.org".to_string(),
        exit: "nl".to_string(),
    }];
    cases.push(("один выход, только xhttp, пин", xhttp_only));

    let mut empty_short_id = base_state();
    empty_short_id.entrance.reality.short_ids = vec![String::new()];
    empty_short_id.exits = vec![full_exit("se", 0x100)];
    cases.push(("пустой shortId входа", empty_short_id));

    let mut no_users = base_state();
    no_users.users.clear();
    no_users.exits = vec![full_exit("se", 0x100)];
    cases.push(("без пользователей", no_users));

    // AWG-вход не настроен: tproxy-инбаунд и правила по нему не рендерятся —
    // конфиг обязан оставаться валидным без публичного dokodemo-слушателя.
    let mut no_awg_entrance = base_state();
    no_awg_entrance.entrance.awg = None;
    no_awg_entrance.users.clear();
    no_awg_entrance.exits = vec![full_exit("se", 0x100)];
    cases.push(("AWG-вход не настроен", no_awg_entrance));

    let mut two_pins = base_state();
    two_pins.exits = vec![full_exit("se", 0x100), full_exit("nl", 0x101)];
    two_pins.pins = vec![
        Pin {
            domain: "pinned-se.example.org".to_string(),
            exit: "se".to_string(),
        },
        Pin {
            domain: "pinned-nl.example.org".to_string(),
            exit: "nl".to_string(),
        },
    ];
    cases.push(("два пина на разные выходы", two_pins));

    cases.push(("без выходов", base_state()));

    // M5: несколько пользователей + отключённая учётка (её нет в инбаунде).
    let mut many_users = base_state();
    many_users.exits = vec![full_exit("se", 0x100)];
    many_users.users.push(User {
        id: 2,
        name: "bob".to_string(),
        reality_uuid: "55555555-5555-5555-5555-555555555555".to_string(),
        awg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADg=".to_string(),
        awg_address: "10.9.0.3".parse().unwrap(),
        enabled: true,
        sub_token: Some("ab".repeat(16)),
        awg_client_private_key: None,
    });
    many_users.users.push(User {
        id: 3,
        name: "ghost".to_string(),
        reality_uuid: "66666666-6666-6666-6666-666666666666".to_string(),
        awg_public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAg=".to_string(),
        awg_address: "10.9.0.4".parse().unwrap(),
        enabled: false,
        sub_token: None,
        awg_client_private_key: None,
    });
    cases.push(("три пользователя, один отключён", many_users.clone()));

    let mut disabled_all = many_users;
    for user in &mut disabled_all.users {
        user.enabled = false;
    }
    cases.push(("все пользователи отключены", disabled_all));

    cases
}

/// Ищет бинарь Xray: VPN_CHAIN_XRAY_BIN, затем `xray` в PATH.
fn xray_binary() -> Option<String> {
    if let Ok(path) = std::env::var("VPN_CHAIN_XRAY_BIN") {
        if !path.is_empty() {
            return Some(path);
        }
    }
    Command::new("xray")
        .arg("version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|_| "xray".to_string())
}

#[test]
fn render_matrix_is_deterministic_and_valid() {
    let xray = xray_binary();
    if xray.is_none() {
        eprintln!("xray не найден (VPN_CHAIN_XRAY_BIN/PATH): `xray run -test` пропущен");
    }
    let temp_dir = std::env::temp_dir().join(format!("vpn-chain-render-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();

    let cases = matrix();
    eprintln!("матрица рендеров: {} кейсов", cases.len());
    for (index, (label, state)) in cases.into_iter().enumerate() {
        let first = render(&state, &lists()).unwrap_or_else(|e| panic!("{label}: {e}"));
        let second = render(&state, &lists()).unwrap();
        assert_eq!(first, second, "{label}: рендер не детерминирован");
        let value: serde_json::Value =
            serde_json::from_str(&first).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert!(value["inbounds"].is_array(), "{label}");
        assert!(value["outbounds"].is_array(), "{label}");

        if let Some(bin) = &xray {
            let config_path: PathBuf = temp_dir.join(format!("case-{index}.json"));
            std::fs::write(&config_path, &first).unwrap();
            let output = Command::new(bin)
                .args(["run", "-test", "-c"])
                .arg(&config_path)
                .output()
                .expect("не удалось запустить xray");
            assert!(
                output.status.success(),
                "{label}: xray run -test не прошёл:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            eprintln!("  [{index}] {label}: xray run -test OK");
        } else {
            eprintln!("  [{index}] {label}: рендер детерминирован (xray -test пропущен)");
        }
    }
    std::fs::remove_dir_all(&temp_dir).unwrap();
}

/// Рендер с access-логом (M9) проходит `xray run -test`; ротация опирается на
/// LoggerService, поэтому проверяем его наличие в том же тесте.
#[test]
fn access_log_config_passes_xray_test() {
    let mut state = base_state();
    state.exits = vec![full_exit("se", 0x100), full_exit("nl", 0x101)];
    state.pins = vec![Pin {
        domain: "pinned.example.org".to_string(),
        exit: "se".to_string(),
    }];

    let temp_dir = std::env::temp_dir().join(format!("vpn-chain-access-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let log_path = temp_dir.join("access.log");
    state.panel.access_log.enabled = true;
    state.panel.access_log.path = log_path.clone();
    let body = render(&state, &lists()).unwrap();
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["log"]["access"], log_path.display().to_string());
    assert_eq!(value["log"]["loglevel"], "warning");
    assert!(value["api"]["services"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s == "LoggerService"));

    let config_path = temp_dir.join("xray.json");
    std::fs::write(&config_path, &body).unwrap();
    if let Some(bin) = xray_binary() {
        let output = Command::new(bin)
            .args(["run", "-test", "-c"])
            .arg(&config_path)
            .output()
            .expect("не удалось запустить xray");
        assert!(
            output.status.success(),
            "xray run -test с access-логом не прошёл:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        eprintln!("xray не найден: проверка `xray run -test` пропущена");
    }

    // выключенный вариант тоже валиден
    state.panel.access_log.enabled = false;
    let disabled = render(&state, &lists()).unwrap();
    let disabled_value: serde_json::Value = serde_json::from_str(&disabled).unwrap();
    assert!(disabled_value["log"].get("access").is_none());
    if let Some(bin) = xray_binary() {
        let config_disabled = temp_dir.join("xray-noaccess.json");
        std::fs::write(&config_disabled, &disabled).unwrap();
        let output = Command::new(bin)
            .args(["run", "-test", "-c"])
            .arg(&config_disabled)
            .output()
            .expect("не удалось запустить xray");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    std::fs::remove_dir_all(&temp_dir).unwrap();
}
