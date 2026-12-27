//! Тесты провижининга выходов на мок-раннере (без реальных серверов).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use serde_json::{json, Value};
use vpn_chain::awg_apply::{CommandOutput, CommandRunner};
use vpn_chain::parsers::parse_vpn_link;
use vpn_chain::provision::{
    apply_and_verify, detect_creds, ensure_awg_peer, ensure_chain_reality, ensure_chain_xhttp,
    ensure_nginx_map, exit_add_command, nginx_map_script, provision_exit, provision_output,
    provision_status, AwgPeer, ChainInbound, ExitCreds, ProvisionReport, AWG_PEER_EMAIL,
    REALITY_CLIENT_EMAIL,
};

/// Раннер, отдающий заранее заданные ответы и запоминающий команды.
struct MockRunner {
    calls: RefCell<Vec<String>>,
    responses: RefCell<VecDeque<CommandOutput>>,
}

impl MockRunner {
    fn new(responses: Vec<CommandOutput>) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            responses: RefCell::new(responses.into()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }
}

fn ok(stdout: &str) -> CommandOutput {
    CommandOutput {
        code: 0,
        stdout: stdout.to_string(),
        stderr: String::new(),
    }
}

impl CommandRunner for MockRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        self.calls
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));
        self.responses
            .borrow_mut()
            .pop_front()
            .ok_or_else(|| "нет заготовленного ответа".to_string())
    }

    fn spawn(&self, _program: &str, _args: &[&str]) -> Result<(), String> {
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

const ENV: &str = "export XUI_PORT=52011\nexport XUI_TOKEN=tok123\n";
const BASE: &str = "/secret/\n";
const INBOUNDS: &str = r#"{"success":true,"obj":[]}"#;
const KEYS: &str = "PrivateKey: PRIV_KEY\nPassword (PublicKey): PUB_KEY\n";
const UUID: &str = "11111111-2222-3333-4444-555555555555\n";

fn creds() -> ExitCreds {
    ExitCreds {
        host: "root@exit".into(),
        xui_port: 52011,
        xui_token: "tok".into(),
        web_base_path: String::new(),
    }
}

#[test]
fn detect_creds_reads_env_and_base_path() {
    let runner = MockRunner::new(vec![ok(ENV), ok(BASE)]);
    let creds = detect_creds(&runner, "root@exit").expect("creds");
    assert_eq!(creds.xui_port, 52011);
    assert_eq!(creds.xui_token, "tok123");
    assert_eq!(creds.web_base_path, "/secret");
    // SSH-транспорт мультиплексируется: десятки API-вызовов идут одним каналом.
    let calls = runner.calls();
    assert!(
        calls[0].contains("ControlMaster=auto"),
        "нужен ControlMaster: {}",
        calls[0]
    );
}

#[test]
fn detect_creds_fails_without_env() {
    let runner = MockRunner::new(vec![ok("")]);
    assert!(detect_creds(&runner, "root@exit").is_err());
}

#[test]
fn reality_inbound_has_flow_and_accept_proxy_protocol() {
    let created = r#"{"success":true,"obj":[{"id":7,"remark":"vpn-chain-reality","port":21000,"protocol":"vless","settings":{},"streamSettings":{}}]}"#;
    let runner = MockRunner::new(vec![
        ok(INBOUNDS), // list_inbounds: инбаунда нет
        ok(KEYS),     // xray x25519
        ok(UUID),     // uuid клиента/инбаунда
        ok(r#"{"success":true}"#),
        ok(created), // list после /inbounds/add
        ok(r#"{"success":true}"#),
    ]);
    let inbound = ensure_chain_reality(&runner, &creds()).expect("reality");
    assert_eq!(inbound.port, 21000);
    assert_eq!(inbound.uuid, UUID.trim());
    assert_eq!(inbound.short_id, "11111111");

    let calls = runner.calls();
    let add = calls
        .iter()
        .find(|c| c.contains("/inbounds/add"))
        .expect("вызов создания инбаунда");
    let client_add = calls
        .iter()
        .find(|c| c.contains("/clients/add"))
        .expect("вызов добавления клиента");
    assert!(
        client_add.contains("xtls-rprx-vision"),
        "клиент Reality-TCP должен иметь flow=xtls-rprx-vision: {client_add}"
    );
    assert!(
        add.contains("acceptProxyProtocol"),
        "нужен acceptProxyProtocol для nginx-stream: {add}"
    );
    assert!(
        add.contains("tcpSettings"),
        "должен быть tcpSettings: {add}"
    );
    assert!(
        add.contains("Bearer tok"),
        "должен передаваться Bearer-токен"
    );
    assert!(
        add.contains("Chrome/124"),
        "нужен браузерный User-Agent (иначе панель режет запрос)"
    );
}

#[test]
fn xhttp_inbound_has_sockopt_and_random_path_without_flow() {
    let created = r#"{"success":true,"obj":[{"id":8,"remark":"vpn-chain-xhttp","port":21100,"protocol":"vless","settings":{},"streamSettings":{}}]}"#;
    let runner = MockRunner::new(vec![
        ok(INBOUNDS),
        ok(KEYS),
        ok(UUID),
        ok(r#"{"success":true}"#),
        ok(created),
        ok(r#"{"success":true}"#),
    ]);
    let inbound = ensure_chain_xhttp(&runner, &creds()).expect("xhttp");
    let path = inbound.path.as_deref().expect("xhttp path");
    assert!(path.starts_with('/'), "path XHTTP: {path}");
    assert_ne!(path, "/vpn-chain-xhttp", "path должен быть случайным");
    assert_eq!(inbound.short_id, "11111111");

    let calls = runner.calls();
    let add = calls
        .iter()
        .find(|c| c.contains("/inbounds/add"))
        .expect("вызов создания инбаунда");
    let client_add = calls
        .iter()
        .find(|c| c.contains("/clients/add"))
        .expect("вызов добавления клиента");
    assert!(
        add.contains("acceptProxyProtocol"),
        "XHTTP должен принимать PROXY: {add}"
    );
    assert!(add.contains("sockopt"), "должен быть sockopt: {add}");
    assert!(
        add.contains("xPaddingBytes"),
        "xhttpSettings должен содержать xPaddingBytes: {add}"
    );
    assert!(
        !client_add.contains("\"flow\""),
        "XHTTP-клиенту flow не нужен: {client_add}"
    );
}

#[test]
fn existing_inbound_is_reused_and_keeps_identity() {
    let existing = r#"{"success":true,"obj":[{
        "id": 9,
        "remark": "vpn-chain-xhttp",
        "port": 21100,
        "protocol": "vless",
        "streamSettings": {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "dest": "www.twitch.tv:443",
                "target": "www.twitch.tv:443",
                "serverNames": ["www.twitch.tv"],
                "shortIds": ["ab12cd34"],
                "settings": {"publicKey": "PUB_EXISTING"}
            },
            "xhttpSettings": {"path": "/random-path", "mode": "auto"},
            "sockopt": {"acceptProxyProtocol": true}
        },
        "settings": {"clients": [{"id": "EXISTING-UUID", "email": "vpn-chain-xhttp"}]}
    }]}"#;
    let runner = MockRunner::new(vec![ok(existing)]);
    let inbound = ensure_chain_xhttp(&runner, &creds()).expect("xhttp reuse");
    assert_eq!(inbound.port, 21100);
    assert_eq!(inbound.uuid, "EXISTING-UUID");
    assert_eq!(inbound.public_key, "PUB_EXISTING");
    assert_eq!(inbound.short_id, "ab12cd34");
    assert_eq!(inbound.sni, "www.twitch.tv");
    assert_eq!(inbound.path.as_deref(), Some("/random-path"));

    let calls = runner.calls();
    assert!(
        !calls.iter().any(|c| c.contains("/inbounds/add")),
        "существующий инбаунд не должен создаваться повторно"
    );
    assert!(
        !calls.iter().any(|c| c.contains("/clients/add")),
        "существующий клиент не должен добавляться повторно"
    );
}

#[test]
fn existing_inbound_without_client_creates_only_client() {
    let existing = r#"{"success":true,"obj":[{
        "id": 7,
        "remark": "vpn-chain-reality",
        "port": 21000,
        "protocol": "vless",
        "streamSettings": {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "dest": "github.com:443",
                "target": "github.com:443",
                "serverNames": ["github.com"],
                "shortIds": ["deadbeef"],
                "settings": {"publicKey": "PUB_EXISTING"}
            },
            "tcpSettings": {"acceptProxyProtocol": true, "header": {"type": "none"}}
        },
        "settings": {"clients": []}
    }]}"#;
    let runner = MockRunner::new(vec![ok(existing), ok(UUID), ok(r#"{"success":true}"#)]);
    let inbound = ensure_chain_reality(&runner, &creds()).expect("reality client add");
    assert_eq!(inbound.uuid, UUID.trim());
    assert_eq!(inbound.public_key, "PUB_EXISTING");
    assert_eq!(inbound.short_id, "deadbeef");
    assert_eq!(inbound.sni, "github.com");

    let calls = runner.calls();
    assert!(
        !calls.iter().any(|c| c.contains("/inbounds/add")),
        "инбаунд уже есть"
    );
    let client_add = calls
        .iter()
        .find(|c| c.contains("/clients/add"))
        .expect("клиент должен быть добавлен");
    assert!(client_add.contains("xtls-rprx-vision"));
}

#[test]
fn existing_inbound_with_wrong_dest_is_repaired_without_touching_clients() {
    // Старый инбаунд: Reality смотрел в 127.0.0.1:8443 вместо SNI-донора,
    // у XHTTP не было sockopt.acceptProxyProtocol. Клиент уже есть.
    let existing = r#"{"success":true,"obj":[{
        "id": 8,
        "remark": "vpn-chain-xhttp",
        "port": 21100,
        "protocol": "vless",
        "up": 1, "down": 2, "total": 0, "enable": true, "expiryTime": 0,
        "listen": "127.0.0.1",
        "streamSettings": {
            "network": "xhttp",
            "security": "reality",
            "realitySettings": {
                "dest": "127.0.0.1:8443",
                "target": "127.0.0.1:8443",
                "serverNames": ["www.twitch.tv"],
                "shortIds": ["ab12cd34"],
                "settings": {"publicKey": "PUB_EXISTING"}
            },
            "xhttpSettings": {"path": "/random-path", "mode": "auto"}
        },
        "settings": {"clients": [{"id": "EXISTING-UUID", "email": "vpn-chain-xhttp"}]},
        "sniffing": {"enabled": true}
    }]}"#;
    let runner = MockRunner::new(vec![ok(existing), ok(r#"{"success":true}"#)]);
    let inbound = ensure_chain_xhttp(&runner, &creds()).expect("repair");
    assert_eq!(inbound.uuid, "EXISTING-UUID");
    assert_eq!(inbound.path.as_deref(), Some("/random-path"));

    let calls = runner.calls();
    let update = calls
        .iter()
        .find(|c| c.contains("/inbounds/update/8"))
        .expect("должен быть inbounds/update для старого инбаунда");
    assert!(
        update.contains("www.twitch.tv:443"),
        "dest/target должны указывать на донора: {update}"
    );
    assert!(
        update.contains("acceptProxyProtocol"),
        "sockopt.acceptProxyProtocol должен появиться: {update}"
    );
    assert!(
        update.contains("EXISTING-UUID"),
        "clients в update сохраняются (3x-ui их игнорирует при записи): {update}"
    );
    assert!(
        !calls
            .iter()
            .any(|c| c.contains("/inbounds/add") || c.contains("/clients/add")),
        "починка не должна создавать дубли"
    );
}

#[test]
fn apply_and_verify_fails_when_client_missing_in_live_config() {
    // chain-ru-x — префикс другого email; проверка обязана требовать точного совпадения.
    let live = r#"{"inbounds":[{"settings":{"clients":[{"email":"chain-ru-x"}]}}]}"#;
    let runner = MockRunner::new(vec![ok("restarted"), ok(live)]);
    let error = apply_and_verify(&runner, &creds(), &["chain-ru"]).unwrap_err();
    assert!(
        error.contains("не появился"),
        "ожидалась ошибка применения, получено: {error}"
    );
}

#[test]
fn apply_and_verify_passes_when_client_present() {
    let live =
        r#"{"inbounds":[{"settings":{"clients":[{"email":"chain-ru"},{"email":"chain-ru-x"}]}}]}"#;
    let runner = MockRunner::new(vec![ok("restarted"), ok(live)]);
    assert!(apply_and_verify(&runner, &creds(), &["chain-ru", "chain-ru-x"]).is_ok());
}

#[test]
fn nginx_map_uses_markers() {
    let runner = MockRunner::new(vec![ok("ok"), ok("nginx ok")]);
    let inbound = ChainInbound {
        remark: "vpn-chain-reality".into(),
        port: 21000,
        email: "chain-ru".into(),
        uuid: "u".into(),
        sni: "github.com".into(),
        public_key: "pub".into(),
        short_id: "sid".into(),
        path: None,
    };
    ensure_nginx_map(&runner, &creds(), &inbound, &inbound).expect("nginx");
    let calls = runner.calls();
    assert!(
        calls.iter().any(|c| c.contains("BEGIN vpn-chain-map")),
        "маркерный блок должен присутствовать"
    );
    assert!(
        calls.iter().any(|c| c.contains("nginx -t")),
        "перед reload нужна проверка nginx -t"
    );
}

/// Временный файл SNI-карты; удаляется при выходе.
struct TempFile {
    path: PathBuf,
}

impl TempFile {
    fn new(name: &str, content: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "vpn-chain-{name}-{}-{}.conf",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, content).expect("запись временного файла");
        Self { path }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn markers() -> BTreeMap<String, String> {
    BTreeMap::from([
        ("github.com".to_string(), "vpn_chain_r21000".to_string()),
        ("www.twitch.tv".to_string(), "vpn_chain_x21100".to_string()),
    ])
}

#[test]
fn nginx_map_script_is_idempotent() {
    let initial = "map $ssl_preread_server_name $upstream {\n    old.example.com 127.0.0.1:9000;\n    default web;\n}\n";
    let file = TempFile::new("sni-map", initial);
    let script = nginx_map_script(&markers(), file.path.to_str().unwrap());

    let run = |script: &str| {
        std::process::Command::new("sh")
            .arg("-c")
            .arg(script)
            .output()
            .expect("запуск sh")
    };
    let first = run(&script);
    assert!(
        first.status.success(),
        "первый запуск: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    let after_first = std::fs::read_to_string(&file.path).unwrap();

    let second = run(&script);
    assert!(
        second.status.success(),
        "повторный запуск: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    let after_second = std::fs::read_to_string(&file.path).unwrap();
    assert_eq!(
        after_first, after_second,
        "повторный провижининг обязан давать ту же карту"
    );

    for marker in [
        "# BEGIN vpn-chain-map",
        "# END vpn-chain-map",
        "# BEGIN vpn-chain-upstreams",
        "# END vpn-chain-upstreams",
    ] {
        assert_eq!(
            after_second.matches(marker).count(),
            1,
            "маркер {marker} должен встречаться один раз:\n{after_second}"
        );
    }
    assert!(after_second.contains("github.com vpn_chain_r21000;"));
    assert!(after_second.contains("www.twitch.tv vpn_chain_x21100;"));
    assert!(after_second.contains("upstream vpn_chain_r21000 {"));
    assert!(after_second.contains("upstream vpn_chain_x21100 {"));
    assert!(
        after_second.contains("old.example.com 127.0.0.1:9000;"),
        "чужие записи карты должны сохраниться"
    );
    assert!(after_second.contains("default web;"));
    let map_pos = after_second.find("# BEGIN vpn-chain-map").unwrap();
    let our_entries = after_second.find("github.com vpn_chain_r21000;").unwrap();
    let default_pos = after_second.find("default web;").unwrap();
    assert!(
        map_pos < our_entries && our_entries < default_pos,
        "блок карты должен стоять перед default web:\n{after_second}"
    );
}

#[test]
fn nginx_map_script_rejects_sni_collision() {
    let initial = "map $ssl_preread_server_name $upstream {\n    github.com 127.0.0.1:9999;\n    default web;\n}\n";
    let file = TempFile::new("sni-collision", initial);
    let script = nginx_map_script(&markers(), file.path.to_str().unwrap());
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&script)
        .output()
        .expect("запуск sh");
    assert!(!output.status.success(), "занятый SNI должен давать ошибку");
    assert!(String::from_utf8_lossy(&output.stderr).contains("SNI уже занят"));
    assert_eq!(
        std::fs::read_to_string(&file.path).unwrap(),
        initial,
        "при коллизии карта не должна меняться"
    );
}

fn sample_awg_inbound(client: Option<Value>) -> Value {
    let clients = client.map(|c| vec![c]).unwrap_or_default();
    json!({
        "id": 100,
        "remark": "xui-awg2",
        "protocol": "amneziawg",
        "port": 443,
        "settings": {
            "server": {
                "privateKey": "SERVER_PRIV",
                "publicKey": "SERVER_PUB",
                "subnetIp": "10.8.1.0",
                "subnetCidr": 24,
                "mtu": 1280,
                "primaryDns": "1.1.1.1",
                "secondaryDns": "8.8.8.8",
                "jc": 4,
                "jmin": 66,
                "jmax": 278,
                "s1": 141,
                "s2": 142,
                "s3": 10,
                "s4": 5,
                "h1": "101",
                "h2": "202",
                "h3": "303",
                "h4": "404",
                "headerProtectionKey": "HPK",
                "contentPaddingAddition": "17-49",
                "randomTrailers": true,
                "disableCookies": true
            },
            "clients": clients
        }
    })
}

fn list_response(inbounds: &[Value]) -> String {
    json!({"success": true, "obj": inbounds}).to_string()
}

#[test]
fn awg_peer_added_without_touching_obfuscation() {
    let before = sample_awg_inbound(None);
    let added_client = json!({
        "email": AWG_PEER_EMAIL,
        "privateKey": "CLIENT_PRIV",
        "publicKey": "CLIENT_PUB",
        "preSharedKey": "PSK",
        "allowedIPs": ["10.8.1.2/32"],
        "keepAlive": 25
    });
    let after = sample_awg_inbound(Some(added_client));
    let runner = MockRunner::new(vec![
        ok(&list_response(&[before])),
        ok(r#"{"success":true}"#),
        ok(&list_response(&[after])),
    ]);
    let mut exit_creds = creds();
    exit_creds.host = "root@exit.example".into();
    let peer = ensure_awg_peer(&runner, &exit_creds, AWG_PEER_EMAIL).expect("awg peer");
    assert_eq!(peer.email, AWG_PEER_EMAIL);
    assert!(peer.link.starts_with("vpn://"));

    let calls = runner.calls();
    let add = calls
        .iter()
        .find(|c| c.contains("/clients/add"))
        .expect("вызов добавления AWG-пира");
    assert!(add.contains(AWG_PEER_EMAIL));
    assert!(
        !add.contains("\"jc\"") && !add.contains("\"h1\""),
        "обфускация инбаунда не должна передаваться в clients/add: {add}"
    );
    assert!(
        !calls.iter().any(|c| c.contains("/inbounds/update")),
        "обфускация не должна меняться через inbounds/update"
    );

    let parsed = parse_vpn_link(&peer.link).expect("vpn:// должен разбираться");
    assert_eq!(parsed.endpoint_host, "exit.example");
    assert_eq!(parsed.endpoint_port, 443);
    assert_eq!(parsed.private_key, "CLIENT_PRIV");
    assert_eq!(parsed.peer_public_key, "SERVER_PUB");
    assert_eq!(parsed.preshared_key.as_deref(), Some("PSK"));
    assert_eq!(parsed.address, vec!["10.8.1.2/32".parse().unwrap()]);
    assert_eq!(parsed.mtu, Some(1280));
    assert_eq!(
        parsed.dns,
        vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()]
    );
    assert_eq!(parsed.keepalive, Some(25.into()));
    assert_eq!(parsed.obfuscation.get("Jc").map(String::as_str), Some("4"));
    assert_eq!(
        parsed.obfuscation.get("Jmin").map(String::as_str),
        Some("66")
    );
    assert_eq!(
        parsed.obfuscation.get("Jmax").map(String::as_str),
        Some("278")
    );
    assert_eq!(
        parsed.obfuscation.get("S1").map(String::as_str),
        Some("141")
    );
    assert_eq!(
        parsed.obfuscation.get("H1").map(String::as_str),
        Some("101")
    );
    assert_eq!(
        parsed
            .obfuscation
            .get("HeaderProtectionKey")
            .map(String::as_str),
        Some("HPK")
    );
    assert_eq!(
        parsed.obfuscation.get("RandomTrailers").map(String::as_str),
        Some("on")
    );
    let allowed: Vec<String> = parsed.allowed_ips.iter().map(ToString::to_string).collect();
    assert_eq!(allowed, vec!["0.0.0.0/0".to_string(), "::/0".to_string()]);
}

#[test]
fn awg_peer_reused_without_clients_add() {
    let existing = sample_awg_inbound(Some(json!({
        "email": AWG_PEER_EMAIL,
        "privateKey": "OLD_PRIV",
        "publicKey": "OLD_PUB",
        "allowedIPs": ["10.8.1.7/32"]
    })));
    let runner = MockRunner::new(vec![ok(&list_response(&[existing]))]);
    let peer = ensure_awg_peer(&runner, &creds(), AWG_PEER_EMAIL).expect("awg reuse");
    assert!(
        !runner.calls().iter().any(|c| c.contains("/clients/add")),
        "существующий AWG-пир повторно не добавляется"
    );
    let parsed = parse_vpn_link(&peer.link).expect("vpn://");
    assert_eq!(parsed.private_key, "OLD_PRIV");
    assert_eq!(parsed.address, vec!["10.8.1.7/32".parse().unwrap()]);
}

#[test]
fn awg_peer_requires_amneziawg_inbound() {
    let runner = MockRunner::new(vec![ok(&list_response(&[json!({
        "id": 1, "remark": "main", "protocol": "vless", "port": 443, "settings": {}
    })]))]);
    let error = ensure_awg_peer(&runner, &creds(), AWG_PEER_EMAIL).unwrap_err();
    assert!(error.contains("amneziawg"), "ошибка: {error}");
}

fn sample_report() -> ProvisionReport {
    let reality = ChainInbound {
        remark: "vpn-chain-reality".into(),
        port: 21000,
        email: "chain-ru".into(),
        uuid: "11111111-1111-1111-1111-111111111111".into(),
        sni: "github.com".into(),
        public_key: "PUB1".into(),
        short_id: "ab12".into(),
        path: None,
    };
    let xhttp = ChainInbound {
        remark: "vpn-chain-xhttp".into(),
        port: 21100,
        email: "chain-ru-x".into(),
        uuid: "22222222-2222-2222-2222-222222222222".into(),
        sni: "www.twitch.tv".into(),
        public_key: "PUB2".into(),
        short_id: "cd34".into(),
        path: Some("/rand".into()),
    };
    ProvisionReport {
        reality,
        xhttp,
        awg: AwgPeer {
            email: AWG_PEER_EMAIL.into(),
            link: "vpn://AWG".into(),
        },
    }
}

#[test]
fn links_and_exit_add_command_include_all_paths() {
    let report = sample_report();
    let reality_link = report.reality_link("root@exit.example");
    assert!(
        reality_link.contains("flow=xtls-rprx-vision"),
        "ссылка: {reality_link}"
    );
    assert!(reality_link.contains("security=reality"));
    assert!(reality_link.contains("11111111-1111-1111-1111-111111111111@exit.example:443"));
    let xhttp_link = report.xhttp_link("root@exit.example");
    assert!(xhttp_link.contains("type=xhttp"));
    assert!(xhttp_link.contains("path=%2Frand") || xhttp_link.contains("path=/rand"));
    assert!(xhttp_link.contains("22222222-2222-2222-2222-222222222222@exit.example:443"));

    let command = exit_add_command("se", 0x100, &report, "root@exit.example");
    assert_eq!(
        command.matches("--vless").count(),
        2,
        "команда exit add должна содержать reality и xhttp: {command}"
    );
    assert!(command.contains("--awg 'vpn://AWG'"));
    assert!(command.contains("--fwmark 256"));

    let output = provision_output("se", 256, "root@exit.example", &report);
    assert!(output.contains("reality: vless://"));
    assert!(output.contains("xhttp:   vless://"));
    assert!(output.contains("awg:     vpn://AWG"));
    assert!(output.contains("vpn-chain exit add se"));
}

#[test]
fn provision_status_reports_chain_state() {
    let reality = json!({
        "id": 1, "remark": "vpn-chain-reality", "port": 21000, "protocol": "vless",
        "settings": {"clients": [{"email": "vpn-chain-reality"}]}
    });
    let awg = sample_awg_inbound(Some(json!({
        "email": AWG_PEER_EMAIL, "privateKey": "K", "publicKey": "P",
        "allowedIPs": ["10.8.1.2/32"]
    })));
    let runner = MockRunner::new(vec![
        ok(ENV),
        ok(BASE),
        ok(&list_response(&[reality, awg])),
        ok("1\n"),
    ]);
    let status = provision_status(&runner, "root@exit").expect("status");
    assert!(status.contains(&format!(
        "reality: инбаунд есть (порт 21000), клиент {REALITY_CLIENT_EMAIL}: есть"
    )));
    assert!(status.contains("xhttp: инбаунда нет"));
    assert!(status.contains("awg: amneziawg-инбаунд есть, пир chain-ru-awg: есть"));
    assert!(status.contains("nginx SNI-маркеры: 1"));
}

/// Мини-симулятор панели 3x-ui на выходе для сквозных мок-тестов M6.
///
/// Хранит инбаунды и клиентов, отвечает на API-вызовы так же, как панель
/// (3.x отдаёт settings/streamSettings объектами, сама генерирует keypair и
/// /32 AWG-клиенту при `clients/add`), и отдаёт живой config.json на проверку.
struct FakePanel {
    calls: RefCell<Vec<String>>,
    inbounds: RefCell<Vec<Value>>,
    next_id: Cell<i64>,
    uuid_counter: Cell<u32>,
    awg_counter: Cell<u8>,
}

impl FakePanel {
    fn new() -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            inbounds: RefCell::new(vec![sample_awg_inbound(None)]),
            next_id: Cell::new(10),
            uuid_counter: Cell::new(1),
            awg_counter: Cell::new(1),
        }
    }

    fn count_calls(&self, needle: &str) -> usize {
        self.calls
            .borrow()
            .iter()
            .filter(|call| call.contains(needle))
            .count()
    }

    fn live_config(&self) -> String {
        let mut inbounds = Vec::new();
        for inbound in self.inbounds.borrow().iter() {
            if inbound.get("protocol").and_then(Value::as_str) == Some("amneziawg") {
                continue;
            }
            let settings = inbound.get("settings").cloned().unwrap_or(Value::Null);
            inbounds.push(json!({"settings": settings}));
        }
        json!({"inbounds": inbounds}).to_string()
    }
}

/// Достаёт JSON из shell-аргумента `-d '<json>'` в команде curl.
fn payload_of(script: &str) -> Value {
    let start = script.find("-d '").map(|i| i + 4).unwrap_or_else(|| {
        panic!("в команде нет -d '<json>': {script}");
    });
    let rest = &script[start..];
    let end = rest.find('\'').expect("закрывающая кавычка payload");
    serde_json::from_str(&rest[..end]).expect("payload — JSON")
}

impl CommandRunner for FakePanel {
    fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
        assert_eq!(program, "ssh");
        let script = args.last().copied().unwrap_or("");
        self.calls
            .borrow_mut()
            .push(format!("{program} {}", args.join(" ")));

        if script.contains("grep -E '^(export )?XUI_(PORT|TOKEN)='") {
            return Ok(ok(ENV));
        }
        if script.contains("sqlite3 /etc/x-ui/x-ui.db") {
            return Ok(ok(BASE));
        }
        if script.contains("x25519") {
            return Ok(ok(KEYS));
        }
        if script.contains("/proc/sys/kernel/random/uuid") {
            let n = self.uuid_counter.get();
            self.uuid_counter.set(n + 1);
            return Ok(ok(&format!("{n:08x}-1111-4111-8111-111111111111\n")));
        }
        if script.contains("/panel/api/inbounds/list") {
            let inbounds = self.inbounds.borrow().clone();
            return Ok(ok(&list_response(&inbounds)));
        }
        if script.contains("/panel/api/inbounds/add") {
            let payload = payload_of(script);
            let mut inbound = payload;
            let id = self.next_id.get();
            self.next_id.set(id + 1);
            inbound["id"] = json!(id);
            for key in ["settings", "streamSettings", "sniffing"] {
                if let Some(text) = inbound.get(key).and_then(Value::as_str) {
                    inbound[key] = serde_json::from_str(text).expect("JSON панели");
                }
            }
            self.inbounds.borrow_mut().push(inbound);
            return Ok(ok(r#"{"success":true}"#));
        }
        if script.contains("/panel/api/clients/add") {
            let payload = payload_of(script);
            let client = payload.get("client").cloned().expect("client");
            let ids: Vec<i64> = payload
                .get("inboundIds")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_i64).collect())
                .unwrap_or_default();
            let mut inbounds = self.inbounds.borrow_mut();
            for id in ids {
                let inbound = inbounds
                    .iter_mut()
                    .find(|inbound| inbound.get("id").and_then(Value::as_i64) == Some(id))
                    .expect("инбаунд для clients/add");
                let mut settings = inbound
                    .get("settings")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let mut client = client.clone();
                if inbound.get("protocol").and_then(Value::as_str) == Some("amneziawg") {
                    let n = self.awg_counter.get();
                    self.awg_counter.set(n + 1);
                    client["privateKey"] = json!(format!("AWG_PRIV_{n}"));
                    client["publicKey"] = json!(format!("AWG_PUB_{n}"));
                    client["allowedIPs"] = json!([format!("10.8.{n}.2/32")]);
                }
                if let Some(clients) = settings["clients"].as_array_mut() {
                    clients.push(client.clone());
                }
                inbound["settings"] = settings;
            }
            return Ok(ok(r#"{"success":true}"#));
        }
        if script.contains("systemctl restart x-ui") {
            return Ok(ok(""));
        }
        if script.contains("cat /usr/local/x-ui/bin/config.json") {
            return Ok(ok(&self.live_config()));
        }
        if script.contains("nginx -t && systemctl reload nginx") {
            return Ok(ok("nginx ok"));
        }
        if script.starts_with("python3 -c") {
            return Ok(ok("ok"));
        }
        if script.contains("grep -c 'BEGIN vpn-chain-map'") {
            return Ok(ok("1\n"));
        }
        Err(format!("FakePanel: неожиданная команда: {script}"))
    }

    fn spawn(&self, _program: &str, _args: &[&str]) -> Result<(), String> {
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

#[test]
fn provision_exit_is_idempotent_on_fake_panel() {
    let panel = FakePanel::new();
    let server_before = panel.inbounds.borrow()[0]["settings"]["server"].clone();

    let first = provision_exit(&panel, "root@exit.example").expect("первый провижининг");
    assert_eq!(
        panel.count_calls("/inbounds/add"),
        2,
        "создаются reality и xhttp"
    );
    assert_eq!(
        panel.count_calls("/clients/add"),
        3,
        "клиенты reality/xhttp + AWG-пир"
    );
    assert_eq!(
        panel.count_calls("/inbounds/update"),
        0,
        "обфускация AWG-инбаунда не меняется"
    );
    let server_after = panel.inbounds.borrow()[0]["settings"]["server"].clone();
    assert_eq!(
        server_before, server_after,
        "настройки обфускации должны остаться байт-в-байт"
    );

    // Реквизиты согласованы друг с другом и с панелью.
    // Созданные Reality-инбаунды смотрят dest/target в SNI-доноров:443.
    {
        let inbounds = panel.inbounds.borrow();
        for (port, donor) in [(21000, "github.com:443"), (21100, "www.twitch.tv:443")] {
            let ib = inbounds
                .iter()
                .find(|ib| ib.get("port").and_then(Value::as_u64) == Some(port))
                .expect("созданный инбаунд");
            let st = ib.get("streamSettings").expect("streamSettings");
            let rs = st.get("realitySettings").expect("realitySettings");
            assert_eq!(rs.get("dest").and_then(Value::as_str), Some(donor));
            assert_eq!(rs.get("target").and_then(Value::as_str), Some(donor));
        }
    }
    let reality_link = first.reality_link("root@exit.example");
    assert!(reality_link.contains("flow=xtls-rprx-vision"));
    assert!(reality_link.contains(&first.reality.uuid));
    assert!(reality_link.contains(&first.reality.public_key));
    assert!(first.reality.path.is_none());
    let xhttp_link = first.xhttp_link("root@exit.example");
    assert!(xhttp_link.contains("type=xhttp"));
    assert!(xhttp_link.contains(&first.xhttp.uuid));
    assert!(xhttp_link.contains(first.xhttp.path.as_deref().unwrap()));
    let awg = parse_vpn_link(&first.awg.link).expect("vpn:// провижининга");
    assert_eq!(awg.endpoint_host, "exit.example");
    assert_eq!(awg.endpoint_port, 443);
    assert_eq!(awg.peer_public_key, "SERVER_PUB");
    assert_eq!(awg.private_key, "AWG_PRIV_1");
    assert_eq!(awg.obfuscation.get("Jc").map(String::as_str), Some("4"));
    assert_eq!(awg.obfuscation.get("Jmin").map(String::as_str), Some("66"));
    assert_eq!(awg.obfuscation.get("H4").map(String::as_str), Some("404"));

    // Готовая команда exit add содержит все три пути.
    let command = exit_add_command("se", 256, &first, "root@exit.example");
    assert_eq!(command.matches("--vless").count(), 2);
    assert!(command.contains("--awg 'vpn://"));
    let output = provision_output("se", 256, "root@exit.example", &first);
    assert!(output.contains("awg:     vpn://"));

    // Повторный запуск: те же реквизиты, никаких новых инбаундов/клиентов.
    let inbounds_before = panel.count_calls("/inbounds/add");
    let clients_before = panel.count_calls("/clients/add");
    let second = provision_exit(&panel, "root@exit.example").expect("повторный провижининг");
    assert_eq!(
        second, first,
        "повторный запуск должен вернуть те же реквизиты (идемпотентность)"
    );
    assert_eq!(panel.count_calls("/inbounds/add"), inbounds_before);
    assert_eq!(panel.count_calls("/clients/add"), clients_before);
    assert_eq!(
        panel.inbounds.borrow()[0]["settings"]["server"],
        server_before
    );

    // Статус после провижининга видит все элементы цепочки.
    let status = provision_status(&panel, "root@exit.example").expect("статус");
    assert!(status.contains("reality: инбаунд есть"));
    assert!(status.contains("xhttp: инбаунд есть"));
    assert!(status.contains("awg: amneziawg-инбаунд есть, пир chain-ru-awg: есть"));
}

#[test]
fn cli_provision_exit_and_status_run_on_fake_panel() {
    use clap::Parser;
    use vpn_chain::cli::{run_with_runner, Cli, SystemRestarterProvider, SystemValidatorProvider};

    let panel = FakePanel::new();
    let cli = Cli::try_parse_from([
        "vpn-chain",
        "provision",
        "exit",
        "--host",
        "root@exit.example",
        "--name",
        "se",
        "--fwmark",
        "256",
    ])
    .expect("разбор provision exit");
    run_with_runner(
        cli,
        &SystemValidatorProvider,
        &SystemRestarterProvider,
        &panel,
    )
    .expect("CLI provision exit на моке");
    assert_eq!(panel.count_calls("/inbounds/add"), 2);
    assert_eq!(panel.count_calls("/clients/add"), 3);

    let cli = Cli::try_parse_from([
        "vpn-chain",
        "provision",
        "status",
        "--host",
        "root@exit.example",
    ])
    .expect("разбор provision status");
    run_with_runner(
        cli,
        &SystemValidatorProvider,
        &SystemRestarterProvider,
        &panel,
    )
    .expect("CLI provision status на моке");
}
