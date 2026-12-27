//! Провижининг выходов: выделенные chain-инбаунды на зарубежном сервере.
//!
//! Все вызовы 3x-ui делаются НА выходе через SSH: панель слушает только
//! 127.0.0.1 по HTTP (TLS терминирует nginx), поэтому HTTP/TLS-клиент не нужен.
//! Транспорт — [`CommandRunner`] из `awg_apply`, что позволяет тестировать
//! провижининг на моках без реальных серверов.
//!
//! Факты, закодированные здесь (найдены на реальном деплое):
//! - Xray 26 отклоняет VLESS+Reality+TCP клиента без `flow=xtls-rprx-vision`;
//! - после `clients/add` нужен рестарт панели, иначе конфиг не применяется —
//!   поэтому [`apply_and_verify`] проверяет клиента в живом `config.json`;
//! - nginx-stream шлёт PROXY v1, поэтому Reality-инбаунд включает
//!   `tcpSettings.acceptProxyProtocol`, а XHTTP — `sockopt.acceptProxyProtocol`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine;
use serde_json::{json, Value};

use crate::awg_apply::CommandRunner;

/// SNI-доноры для chain-Reality (без коллизий с пользовательскими/telemt).
const SNI_POOL: &[&str] = &[
    "github.com",
    "www.twitch.tv",
    "discord.com",
    "www.cloudflare.com",
    "mozilla.org",
];

/// Файл SNI-карты nginx-stream на выходе.
pub const SNI_MAP_PATH: &str = "/etc/nginx/stream.d/shvpn-sni-map.conf";
/// Живой конфиг Xray, который пишет панель после применения.
const LIVE_CONFIG_PATH: &str = "/usr/local/x-ui/bin/config.json";
/// Имя AWG-пира цепочки в существующем amneziawg-инбаунде.
pub const AWG_PEER_EMAIL: &str = "chain-ru-awg";
/// Email клиента выделенного chain-Reality-инбаунда (уникальный, чтобы не
/// затрагивать существующих пользователей выхода, в т.ч. `chain-ru`).
pub const REALITY_CLIENT_EMAIL: &str = "vpn-chain-reality";
/// Email клиента выделенного chain-XHTTP-инбаунда.
pub const XHTTP_CLIENT_EMAIL: &str = "vpn-chain-xhttp";

/// Реквизиты управления выходом.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCreds {
    pub host: String,
    pub xui_port: u16,
    pub xui_token: String,
    pub web_base_path: String,
}

/// Созданный chain-инбаунд.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainInbound {
    /// remark инбаунда (`vpn-chain-reality` / `vpn-chain-xhttp`).
    pub remark: String,
    /// Порт на localhost выхода.
    pub port: u16,
    /// Имя клиента в панели.
    pub email: String,
    /// UUID клиента.
    pub uuid: String,
    /// SNI-донор (он же serverName Reality).
    pub sni: String,
    /// Публичный ключ Reality.
    pub public_key: String,
    /// shortId Reality.
    pub short_id: String,
    /// Путь XHTTP (только для xhttp).
    pub path: Option<String>,
}

/// AWG-пир цепочки на выходе и его клиентский конфиг.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgPeer {
    pub email: String,
    /// `vpn://` (base64url от `.conf` AmneziaWG 3.1).
    pub link: String,
}

/// Итог провижининга: готовые реквизиты для `exit add`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionReport {
    pub reality: ChainInbound,
    pub xhttp: ChainInbound,
    pub awg: AwgPeer,
}

/// Отбрасывает `user@` из SSH-хоста: в ссылках нужен только адрес.
fn host_only(host: &str) -> &str {
    host.rsplit('@').next().unwrap_or(host)
}

/// Endpoint для конфига AWG; IPv6-хост заключается в скобки.
fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl ProvisionReport {
    /// Reality-ссылка для выхода (с flow — без него Xray 26 отклоняет).
    pub fn reality_link(&self, host: &str) -> String {
        let i = &self.reality;
        format!(
            "vless://{}@{}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=tcp#vpn-chain-{}",
            i.uuid, host_only(host), i.sni, i.public_key, i.short_id, i.remark
        )
    }

    /// XHTTP-ссылка для выхода.
    pub fn xhttp_link(&self, host: &str) -> String {
        let i = &self.xhttp;
        format!(
            "vless://{}@{}:443?encryption=none&security=reality&sni={}&fp=chrome&pbk={}&sid={}&type=xhttp&path={}&mode=auto#vpn-chain-{}",
            i.uuid,
            host_only(host),
            i.sni,
            i.public_key,
            i.short_id,
            i.path.as_deref().unwrap_or("/"),
            i.remark
        )
    }
}

/// Выполняет команду на выходе через SSH.
pub(crate) fn ssh(runner: &dyn CommandRunner, host: &str, script: &str) -> Result<String, String> {
    // Мультиплексирование: десятки вызовов API идут по одному SSH-соединению,
    // иначе sshd на выходе упирается в MaxStartups и рвёт подключения.
    let control = format!("/tmp/vpn-chain-{}", host.replace(['@', ':', '/'], "_"));
    let output = runner.run(
        "ssh",
        &[
            "-o",
            "ControlMaster=auto",
            "-o",
            &format!("ControlPath={control}"),
            "-o",
            "ControlPersist=60",
            host,
            script,
        ],
    )?;
    if output.code != 0 {
        return Err(format!(
            "ssh {host}: код {}: {}",
            output.code,
            output.stderr.trim()
        ));
    }
    Ok(output.stdout)
}

/// Экранирует строку для одинарных кавычек POSIX shell.
pub(crate) fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Достаёт JSON-поле панели: 3x-ui возвращает часть полей объектом, а старые
/// версии — строкой с JSON внутри. Поддерживаются оба вида.
pub(crate) fn nested_json(value: &Value, key: &str) -> Value {
    match value.get(key) {
        Some(Value::String(text)) => serde_json::from_str(text).unwrap_or(Value::Null),
        Some(other) => other.clone(),
        None => Value::Null,
    }
}

/// Читает реквизиты управления из `/etc/shvpn/env.sh` и БД панели.
pub fn detect_creds(runner: &dyn CommandRunner, host: &str) -> Result<ExitCreds, String> {
    let env = ssh(
        runner,
        host,
        "grep -E '^(export )?XUI_(PORT|TOKEN)=' /etc/shvpn/env.sh",
    )?;
    let mut port = None;
    let mut token = None;
    for line in env.lines() {
        let line = line.trim().trim_start_matches("export ");
        if let Some(value) = line.strip_prefix("XUI_PORT=") {
            port = value.trim().trim_matches('"').parse::<u16>().ok();
        } else if let Some(value) = line.strip_prefix("XUI_TOKEN=") {
            token = Some(value.trim().trim_matches('"').to_string());
        }
    }
    let (Some(port), Some(token)) = (port, token) else {
        return Err(format!(
            "не найдены XUI_PORT/XUI_TOKEN в /etc/shvpn/env.sh на {host}"
        ));
    };
    let base = ssh(
        runner,
        host,
        "sqlite3 /etc/x-ui/x-ui.db \"SELECT value FROM settings WHERE key='webBasePath'\"",
    )
    .unwrap_or_default();
    Ok(ExitCreds {
        host: host.to_string(),
        xui_port: port,
        xui_token: token,
        web_base_path: base.trim().trim_end_matches('/').to_string(),
    })
}

/// Вызов API панели на выходе (HTTP на localhost, Bearer + браузерный UA).
pub fn api(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Value, String> {
    let url = format!(
        "http://127.0.0.1:{}{}/panel/api{}",
        creds.xui_port, creds.web_base_path, path
    );
    let mut parts = vec![
        "curl".to_string(),
        "-s".to_string(),
        "-m".to_string(),
        "30".to_string(),
        "-H".to_string(),
        shell_quote(&format!("Authorization: Bearer {}", creds.xui_token)),
        "-H".to_string(),
        shell_quote("User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
        "-H".to_string(),
        shell_quote("Accept: application/json"),
    ];
    if let Some(body) = body {
        parts.push("-H".to_string());
        parts.push(shell_quote("Content-Type: application/json"));
        parts.push("-X".to_string());
        parts.push(method.to_string());
        parts.push("-d".to_string());
        parts.push(shell_quote(body));
    }
    parts.push(shell_quote(&url));
    let script = parts.join(" ");

    let output = ssh(runner, &creds.host, &script)?;
    let value: Value = serde_json::from_str(&output).map_err(|error| {
        format!(
            "ответ панели не JSON ({error}); url={url}; вывод: {}",
            output.chars().take(200).collect::<String>()
        )
    })?;
    if value.get("success").and_then(Value::as_bool) != Some(true) {
        return Err(format!(
            "панель вернула ошибку: {}",
            value
                .get("msg")
                .and_then(Value::as_str)
                .unwrap_or("без сообщения")
        ));
    }
    Ok(value.get("obj").cloned().unwrap_or(Value::Null))
}

/// Список инбаундов панели.
pub fn list_inbounds(runner: &dyn CommandRunner, creds: &ExitCreds) -> Result<Vec<Value>, String> {
    let obj = api(runner, creds, "GET", "/inbounds/list", None)?;
    Ok(obj.as_array().cloned().unwrap_or_default())
}

fn inbound_id_by_remark(inbounds: &[Value], remark: &str) -> Option<i64> {
    inbounds.iter().find_map(|inbound| {
        (inbound.get("remark").and_then(Value::as_str) == Some(remark))
            .then(|| inbound.get("id").and_then(Value::as_i64))
            .flatten()
    })
}

fn free_port(inbounds: &[Value], from: u16) -> u16 {
    let used: Vec<u16> = inbounds
        .iter()
        .filter_map(|i| i.get("port").and_then(Value::as_u64))
        .map(|p| p as u16)
        .collect();
    let mut port = from;
    while used.contains(&port) {
        port += 1;
    }
    port
}

/// Есть ли клиент с таким email в `settings.clients` инбаунда.
fn client_exists(inbound: &Value, email: &str) -> bool {
    nested_json(inbound, "settings")
        .get("clients")
        .and_then(Value::as_array)
        .is_some_and(|clients| {
            clients
                .iter()
                .any(|client| client.get("email").and_then(Value::as_str) == Some(email))
        })
}

/// Генерирует пару ключей Reality на выходе.
pub(crate) fn gen_keys(runner: &dyn CommandRunner, host: &str) -> Result<(String, String), String> {
    let out = ssh(
        runner,
        host,
        "X=$(command -v xray || echo /usr/local/x-ui/bin/xray-linux-amd64); $X x25519",
    )?;
    let mut private = None;
    let mut public = None;
    for line in out.lines() {
        if let Some((key, value)) = line.split_once(':') {
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if value.is_empty() {
                continue;
            }
            if key.starts_with("private") {
                private = Some(value);
            } else if key.contains("password") || key.contains("public") {
                public = Some(value);
            }
        }
    }
    match (private, public) {
        (Some(private), Some(public)) => Ok((private, public)),
        _ => Err(format!(
            "не удалось разобрать `xray x25519` на {host}: {out}"
        )),
    }
}

fn new_uuid(runner: &dyn CommandRunner, host: &str) -> Result<String, String> {
    let out = ssh(runner, host, "cat /proc/sys/kernel/random/uuid")?;
    let uuid = out.trim().to_string();
    if uuid.is_empty() {
        return Err(format!("не удалось получить uuid на {host}"));
    }
    Ok(uuid)
}

/// Параметры создаваемого chain-инбаунда.
struct ChainSpec<'a> {
    remark: &'a str,
    email: &'a str,
    network: &'a str,
    sni: &'a str,
    port_from: u16,
}

/// Добавляет клиента в инбаунд; ошибка панели не глотается.
fn add_chain_client(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    inbound_id: i64,
    email: &str,
    network: &str,
    uuid: &str,
) -> Result<(), String> {
    // Клиент: Reality-TCP требует flow=xtls-rprx-vision, иначе Xray 26 отклоняет.
    let mut client = json!({
        "id": uuid,
        "email": email,
        "enable": true,
        "limitIp": 0,
        "totalGB": 0,
        "expiryTime": 0,
        "tgId": 0,
        "subId": "",
        "reset": 0,
        "comment": "vpn-chain",
    });
    if network == "tcp" {
        client["flow"] = json!("xtls-rprx-vision");
    }
    let payload = json!({"client": client, "inboundIds": [inbound_id]});
    api(
        runner,
        creds,
        "POST",
        "/clients/add",
        Some(&payload.to_string()),
    )?;
    Ok(())
}

/// Собирает описание существующего chain-инбаунда из ответа панели.
fn chain_from_existing(inbound: &Value, spec: &ChainSpec<'_>) -> Result<ChainInbound, String> {
    let remark = spec.remark;
    let port = inbound
        .get("port")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("у инбаунда {remark} не найден порт"))? as u16;
    let stream = nested_json(inbound, "streamSettings");
    let reality = stream
        .get("realitySettings")
        .cloned()
        .unwrap_or(Value::Null);
    let reality_inner = reality.get("settings").cloned().unwrap_or(Value::Null);
    let sni = reality
        .get("serverNames")
        .and_then(|names| names.get(0))
        .and_then(Value::as_str)
        .or_else(|| reality_inner.get("serverName").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .unwrap_or(spec.sni)
        .to_string();
    let public_key = reality_inner
        .get("publicKey")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("у инбаунда {remark} нет publicKey Reality"))?
        .to_string();
    let short_id = reality
        .get("shortIds")
        .and_then(|ids| ids.get(0))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let path = if spec.network == "xhttp" {
        Some(
            stream
                .get("xhttpSettings")
                .and_then(|xhttp| xhttp.get("path"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| format!("у инбаунда {remark} нет xhttpSettings.path"))?
                .to_string(),
        )
    } else {
        None
    };
    Ok(ChainInbound {
        remark: remark.to_string(),
        port,
        email: spec.email.to_string(),
        uuid: String::new(),
        sni,
        public_key,
        short_id,
        path,
    })
}

/// Чинит существующий chain-инбаунд, созданный старой версией/руками:
/// dest/target Reality должны указывать на SNI-донора (`sni:443`), а PROXY
/// protocol — приниматься на соответствующем транспорте. Клиенты не
/// трогаются (3x-ui `/inbounds/update` игнорирует `settings.clients`).
fn repair_chain_stream(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    inbound: &Value,
    id: i64,
    spec: &ChainSpec<'_>,
) -> Result<(), String> {
    let mut stream = nested_json(inbound, "streamSettings");
    if !stream.is_object() {
        return Err(format!("у инбаунда {} нет streamSettings", spec.remark));
    }
    let existing_sni = stream
        .get("realitySettings")
        .and_then(|r| r.get("serverNames"))
        .and_then(|n| n.get(0))
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .unwrap_or(spec.sni);
    let donor = format!("{existing_sni}:443");
    let mut changed = false;
    if let Some(reality) = stream
        .get_mut("realitySettings")
        .and_then(Value::as_object_mut)
    {
        for key in ["dest", "target"] {
            if reality.get(key).and_then(Value::as_str) != Some(donor.as_str()) {
                reality.insert(key.to_string(), json!(donor));
                changed = true;
            }
        }
    }
    let flag_path = if spec.network == "xhttp" {
        ("sockopt", "acceptProxyProtocol")
    } else {
        ("tcpSettings", "acceptProxyProtocol")
    };
    let proxy_ok = stream
        .get(flag_path.0)
        .and_then(|section| section.get(flag_path.1))
        .and_then(Value::as_bool)
        == Some(true);
    if !proxy_ok {
        let section = stream
            .as_object_mut()
            .expect("streamSettings — объект")
            .entry(flag_path.0.to_string())
            .or_insert_with(|| json!({}));
        section[flag_path.1] = json!(true);
        changed = true;
    }
    if !changed {
        return Ok(());
    }

    let payload = json!({
        "id": id,
        "up": inbound.get("up").and_then(Value::as_u64).unwrap_or(0),
        "down": inbound.get("down").and_then(Value::as_u64).unwrap_or(0),
        "total": inbound.get("total").and_then(Value::as_u64).unwrap_or(0),
        "remark": inbound.get("remark").cloned().unwrap_or_else(|| json!(spec.remark)),
        "enable": inbound.get("enable").cloned().unwrap_or(json!(true)),
        "expiryTime": inbound.get("expiryTime").and_then(Value::as_i64).unwrap_or(0),
        "listen": inbound.get("listen").cloned().unwrap_or_else(|| json!("127.0.0.1")),
        "port": inbound.get("port").cloned().unwrap_or(Value::Null),
        "protocol": inbound.get("protocol").cloned().unwrap_or_else(|| json!("vless")),
        "settings": nested_json(inbound, "settings").to_string(),
        "streamSettings": stream.to_string(),
        "sniffing": nested_json(inbound, "sniffing").to_string(),
    });
    api(
        runner,
        creds,
        "POST",
        &format!("/inbounds/update/{id}"),
        Some(&payload.to_string()),
    )?;
    Ok(())
}

/// Ищет/создаёт chain-инбаунд и клиента в нём.
fn ensure_chain(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    spec: &ChainSpec<'_>,
) -> Result<ChainInbound, String> {
    let remark = spec.remark;
    let inbounds = list_inbounds(runner, creds)?;

    if let Some(inbound) = inbounds
        .iter()
        .find(|i| i.get("remark").and_then(Value::as_str) == Some(remark))
    {
        let id = inbound
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| format!("у инбаунда {remark} не найден id"))?;
        repair_chain_stream(runner, creds, inbound, id, spec)?;
        let mut report = chain_from_existing(inbound, spec)?;
        let existing_uuid = nested_json(inbound, "settings")
            .get("clients")
            .and_then(Value::as_array)
            .and_then(|clients| {
                clients.iter().find_map(|client| {
                    (client.get("email").and_then(Value::as_str) == Some(spec.email))
                        .then(|| client.get("id").and_then(Value::as_str))
                        .flatten()
                })
            })
            .filter(|uuid| !uuid.is_empty())
            .map(str::to_string);
        report.uuid = match existing_uuid {
            Some(uuid) => uuid,
            None => {
                let uuid = new_uuid(runner, &creds.host)?;
                add_chain_client(runner, creds, id, spec.email, spec.network, &uuid)?;
                uuid
            }
        };
        return Ok(report);
    }

    let port = free_port(&inbounds, spec.port_from);
    let (private_key, public_key) = gen_keys(runner, &creds.host)?;
    let uuid = new_uuid(runner, &creds.host)?;
    let short_id = uuid.split('-').next().unwrap_or("").to_string();
    let xhttp_path = (spec.network == "xhttp").then(|| format!("/{}", uuid.replace('-', "")));

    // Reality server берёт настоящий TLS-хендшейк у SNI-донора (dest/target):
    // 127.0.0.1:8443 здесь не годится — это чужой сервис, а не донор SNI.
    let donor = format!("{}:443", spec.sni);
    let reality = json!({
        "show": false,
        "xver": 0,
        "dest": donor,
        "target": donor,
        "serverNames": [spec.sni],
        "privateKey": private_key,
        "shortIds": [short_id],
        "settings": {
            "publicKey": public_key,
            "fingerprint": "chrome",
            "serverName": "",
            "spiderX": "/",
        },
    });
    let mut stream = json!({
        "network": spec.network,
        "security": "reality",
        "realitySettings": reality,
    });
    if let Some(path) = &xhttp_path {
        stream["xhttpSettings"] = json!({
            "path": path,
            "mode": "auto",
            "xPaddingBytes": "100-1000",
        });
        stream["sockopt"] = json!({"acceptProxyProtocol": true});
    } else {
        stream["tcpSettings"] = json!({"acceptProxyProtocol": true, "header": {"type": "none"}});
    }
    let settings = json!({"clients": [], "decryption": "none", "fallbacks": []});
    let payload = json!({
        "up": 0, "down": 0, "total": 0,
        "remark": remark, "enable": true, "expiryTime": 0,
        "listen": "127.0.0.1", "port": port, "protocol": "vless",
        "settings": settings.to_string(),
        "streamSettings": stream.to_string(),
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]},
    });
    api(
        runner,
        creds,
        "POST",
        "/inbounds/add",
        Some(&payload.to_string()),
    )?;
    let inbounds = list_inbounds(runner, creds)?;
    let id = inbound_id_by_remark(&inbounds, remark)
        .ok_or_else(|| format!("инбаунд {remark} не появился после создания"))?;
    add_chain_client(runner, creds, id, spec.email, spec.network, &uuid)?;

    Ok(ChainInbound {
        remark: remark.to_string(),
        port,
        email: spec.email.to_string(),
        uuid,
        sni: spec.sni.to_string(),
        public_key,
        short_id,
        path: xhttp_path,
    })
}

/// Рестарт панели и проверка, что клиенты попали в живой конфиг.
pub fn apply_and_verify(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    emails: &[&str],
) -> Result<(), String> {
    ssh(runner, &creds.host, "systemctl restart x-ui && sleep 3")?;
    let config = ssh(runner, &creds.host, &format!("cat {LIVE_CONFIG_PATH}"))?;
    let live: Value = serde_json::from_str(&config)
        .map_err(|error| format!("живой config.json не разобран: {error}"))?;
    for email in emails {
        if !live_has_client(&live, email) {
            return Err(format!(
                "клиент {email} не появился в живом config.json после рестарта панели"
            ));
        }
    }
    Ok(())
}

/// Проверяет наличие клиента по email в структуре живого config.json.
fn live_has_client(live: &Value, email: &str) -> bool {
    live.get("inbounds")
        .and_then(Value::as_array)
        .is_some_and(|inbounds| {
            inbounds.iter().any(|inbound| {
                nested_json(inbound, "settings")
                    .get("clients")
                    .and_then(Value::as_array)
                    .is_some_and(|clients| {
                        clients.iter().any(|client| {
                            client.get("email").and_then(Value::as_str) == Some(email)
                        })
                    })
            })
        })
}

/// Python-скрипт идемпотентной замены маркеров в SNI-карте nginx.
///
/// Данные (путь, записи map, upstream-блоки) передаются в base64, чтобы не
/// возиться с экранированием в shell. Маркеры уникальны и ограничены целыми
/// строками. Если SNI уже занят чужим правилом карты — ошибка до записи.
pub fn nginx_map_script(markers: &BTreeMap<String, String>, map_path: &str) -> String {
    let mut entries = String::new();
    let mut upstreams = String::new();
    for (sni, upstream) in markers {
        entries.push_str(&format!("    {sni} {upstream};\n"));
        if upstream.starts_with("vpn_chain_") {
            let port: String = upstream
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            upstreams.push_str(&format!(
                "upstream {upstream} {{\n    server 127.0.0.1:{port};\n}}\n"
            ));
        }
    }
    let payload = format!("{map_path}----{entries}----{upstreams}");
    let encoded = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
    let script = NGINX_MAP_PY.replace("__PAYLOAD__", &encoded);
    format!("python3 -c \"{script}\"")
}

/// Тексты Python-скрипта для SNI-карты (без двойных кавычек — shell-обёртка).
const NGINX_MAP_PY: &str = "import base64,pathlib,re,sys;p,e,u=base64.b64decode('__PAYLOAD__').decode().split('----');p=pathlib.Path(p);t=p.read_text();t=re.sub(r'# BEGIN vpn-chain-map\\n.*?# END vpn-chain-map\\n','',t,count=1,flags=re.S);t=re.sub(r'\\n*# BEGIN vpn-chain-upstreams\\n.*?# END vpn-chain-upstreams\\n?$','',t,count=1,flags=re.S);[(sys.exit('vpn-chain: SNI уже занят: '+l.split()[0]) if re.search(r'(?m)^[ \\t]*'+re.escape(l.split()[0])+r'[ \\t]+',t) else None) for l in e.splitlines()];b='# BEGIN vpn-chain-map\\n'+e+'# END vpn-chain-map\\n';m=re.search(r'(?m)^[ \\t]*default[ \\t]+web[ \\t]*;',t);t=(t[:m.start()]+b+t[m.start():]) if m else (t.rstrip()+'\\n'+b);p.write_text(t.rstrip()+'\\n\\n# BEGIN vpn-chain-upstreams\\n'+u+'# END vpn-chain-upstreams\\n');print('ok')";

/// Добавляет/обновляет маркерные блоки в nginx SNI-карте выхода.
pub fn ensure_nginx_map(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    reality: &ChainInbound,
    xhttp: &ChainInbound,
) -> Result<(), String> {
    let markers = BTreeMap::from([
        (reality.sni.clone(), format!("vpn_chain_r{}", reality.port)),
        (xhttp.sni.clone(), format!("vpn_chain_x{}", xhttp.port)),
    ]);
    let script = nginx_map_script(&markers, SNI_MAP_PATH);
    ssh(runner, &creds.host, &script)?;
    ssh(runner, &creds.host, "nginx -t && systemctl reload nginx")?;
    Ok(())
}

/// Выдаёт строку `exit add` со всеми путями (reality + xhttp + AWG).
pub fn exit_add_command(name: &str, fwmark: u32, report: &ProvisionReport, host: &str) -> String {
    format!(
        "vpn-chain exit add {name} --fwmark {fwmark} --vless '{}' --vless '{}' --awg '{}'",
        report.reality_link(host),
        report.xhttp_link(host),
        report.awg.link
    )
}

/// Полный текст вывода команды `provision exit`: ссылки, AWG и готовая
/// команда `exit add`. Секреты идут только в stdout, не в файлы.
pub fn provision_output(name: &str, fwmark: u32, host: &str, report: &ProvisionReport) -> String {
    format!(
        "reality: {}\nxhttp:   {}\nawg:     {}\n\n{}",
        report.reality_link(host),
        report.xhttp_link(host),
        report.awg.link,
        exit_add_command(name, fwmark, report, host)
    )
}

/// Создаёт (или находит) выделенный chain-Reality-инбаунд.
pub fn ensure_chain_reality(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
) -> Result<ChainInbound, String> {
    ensure_chain(
        runner,
        creds,
        &ChainSpec {
            remark: "vpn-chain-reality",
            email: REALITY_CLIENT_EMAIL,
            network: "tcp",
            sni: SNI_POOL[0],
            port_from: 21000,
        },
    )
}

/// Создаёт (или находит) выделенный chain-XHTTP-инбаунд.
pub fn ensure_chain_xhttp(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
) -> Result<ChainInbound, String> {
    ensure_chain(
        runner,
        creds,
        &ChainSpec {
            remark: "vpn-chain-xhttp",
            email: XHTTP_CLIENT_EMAIL,
            network: "xhttp",
            sni: SNI_POOL[1],
            port_from: 21100,
        },
    )
}

/// Текстовое значение поля панели (число/строка); пустые и null — None.
fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

/// Панель отдаёт поля обфускации AmneziaWG 3.1 в camelCase `server`; в
/// клиентском конфиге — привычные имена AmneziaWG. Пары «поле панели →
/// строка конфига».
const AWG_OBFUSCATION_FIELDS: &[(&str, &str)] = &[
    ("jc", "Jc"),
    ("jmin", "Jmin"),
    ("jmax", "Jmax"),
    ("s1", "S1"),
    ("s2", "S2"),
    ("s3", "S3"),
    ("s4", "S4"),
    ("h1", "H1"),
    ("h2", "H2"),
    ("h3", "H3"),
    ("h4", "H4"),
    ("i1", "I1"),
    ("i2", "I2"),
    ("i3", "I3"),
    ("i4", "I4"),
    ("i5", "I5"),
    ("headerProtectionKey", "HeaderProtectionKey"),
    ("contentPaddingAddition", "ContentPaddingAddition"),
    ("rekeyAfterTime", "RekeyAfterTime"),
    ("rekeyTimeout", "RekeyTimeout"),
    ("rejectAfterTime", "RejectAfterTime"),
    ("keepaliveTimeout", "KeepaliveTimeout"),
    ("maxHandshakeAttempts", "MaxHandshakeAttempts"),
];

/// Находит amneziawg-инбаунд и возвращает (inbound, settings).
fn find_awg_inbound(inbounds: &[Value]) -> Result<(&Value, Value), String> {
    let inbound = inbounds
        .iter()
        .find(|i| i.get("protocol").and_then(Value::as_str) == Some("amneziawg"))
        .ok_or_else(|| "на выходе нет amneziawg-инбаунда".to_string())?;
    let settings = nested_json(inbound, "settings");
    Ok((inbound, settings))
}

/// Строит клиентский `.conf` AmneziaWG 3.1 из настроек инбаунда и пира.
///
/// Параметры обфускации берутся из `settings.server` как есть (без правок и
/// без обновления инбаунда), чтобы совпадать с сервером байт-в-байт по смыслу.
fn build_awg_conf(
    host: &str,
    port: u16,
    server: &Value,
    client: &Value,
    email: &str,
) -> Result<String, String> {
    let private_key = client
        .get("privateKey")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("панель не выдала privateKey для AWG-пира {email}"))?;
    let client_public = client.get("publicKey").and_then(Value::as_str);
    if let Some(public) = client_public {
        if public.is_empty() {
            return Err(format!("пустой publicKey у AWG-пира {email}"));
        }
    }
    let allowed: Vec<String> = client
        .get("allowedIPs")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if allowed.is_empty() {
        return Err(format!(
            "панель не выдала allowedIPs для AWG-пира {email} (пустой AllowedIPs отбрасывает инбаунд)"
        ));
    }
    let server_public = server
        .get("publicKey")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "у amneziawg-инбаунда нет server.publicKey".to_string())?;

    let mut out = String::new();
    out.push_str("[Interface]\n");
    writeln!(out, "PrivateKey = {private_key}").expect("запись в String");
    writeln!(out, "Address = {}", allowed.join(", ")).expect("запись в String");
    let dns: Vec<String> = ["primaryDns", "secondaryDns"]
        .iter()
        .filter_map(|key| server.get(*key).and_then(value_text))
        .collect();
    if !dns.is_empty() {
        writeln!(out, "DNS = {}", dns.join(", ")).expect("запись в String");
    }
    if let Some(mtu) = server.get("mtu").and_then(value_text) {
        writeln!(out, "MTU = {mtu}").expect("запись в String");
    }
    for (panel_key, conf_key) in AWG_OBFUSCATION_FIELDS {
        if let Some(value) = server.get(*panel_key).and_then(value_text) {
            writeln!(out, "{conf_key} = {value}").expect("запись в String");
        }
    }
    if server.get("randomTrailers").and_then(Value::as_bool) == Some(true) {
        out.push_str("RandomTrailers = on\n");
    }
    if server.get("disableCookies").and_then(Value::as_bool) == Some(true) {
        out.push_str("DisableCookies = on\n");
    }

    out.push_str("\n[Peer]\n");
    writeln!(out, "PublicKey = {server_public}").expect("запись в String");
    if let Some(preshared) = client
        .get("preSharedKey")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
    {
        writeln!(out, "PresharedKey = {preshared}").expect("запись в String");
    }
    let server_allowed = server
        .get("clientAllowedIPs")
        .and_then(value_text)
        .unwrap_or_else(|| "0.0.0.0/0, ::/0".to_string());
    writeln!(out, "AllowedIPs = {server_allowed}").expect("запись в String");
    writeln!(out, "Endpoint = {}", format_endpoint(host_only(host), port))
        .expect("запись в String");
    // Keepalive-диапазоны (`15-25`) парсер vpn-chain не принимает — их не
    // выводим, чтобы готовая команда `exit add --awg vpn://...` разбиралась.
    if let Some(keepalive) = client.get("keepAlive") {
        let numeric = match keepalive {
            Value::Number(number) => number.as_u64().filter(|v| *v > 0 && *v <= u16::MAX as u64),
            Value::String(text) => text.parse::<u16>().ok().filter(|v| *v > 0).map(u64::from),
            _ => None,
        };
        if let Some(value) = numeric {
            writeln!(out, "PersistentKeepalive = {value}").expect("запись в String");
        }
    }
    Ok(out)
}

/// Ищет пира в `settings.clients` amneziawg-инбаунда.
fn find_awg_client(inbound: &Value, email: &str) -> Option<Value> {
    nested_json(inbound, "settings")
        .get("clients")
        .and_then(Value::as_array)
        .and_then(|clients| {
            clients
                .iter()
                .find(|client| client.get("email").and_then(Value::as_str) == Some(email))
                .cloned()
        })
}

/// Добавляет (или находит) AWG-пир в существующем amneziawg-инбаунде,
/// не изменяя его обфускацию, и возвращает готовый `vpn://`-конфиг.
pub fn ensure_awg_peer(
    runner: &dyn CommandRunner,
    creds: &ExitCreds,
    email: &str,
) -> Result<AwgPeer, String> {
    let inbounds = list_inbounds(runner, creds)?;
    let (inbound, _) = find_awg_inbound(&inbounds)?;
    let id = inbound
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| "у amneziawg-инбаунда не найден id".to_string())?;
    let port = inbound
        .get("port")
        .and_then(Value::as_u64)
        .ok_or_else(|| "у amneziawg-инбаунда не найден порт".to_string())? as u16;

    let (client, server) = match find_awg_client(inbound, email) {
        Some(client) => {
            let server = nested_json(inbound, "settings")
                .get("server")
                .cloned()
                .unwrap_or(Value::Null);
            (client, server)
        }
        None => {
            // Поля ключей/адреса не задаём: панель 3x-ui генерирует keypair и
            // свободный /32 AmneziaWG-клиента сама (AmneziaWG backend).
            let client = json!({
                "email": email,
                "enable": true,
                "limitIp": 0,
                "totalGB": 0,
                "expiryTime": 0,
                "tgId": 0,
                "subId": "",
                "reset": 0,
                "comment": "vpn-chain",
            });
            let payload = json!({"client": client, "inboundIds": [id]});
            api(
                runner,
                creds,
                "POST",
                "/clients/add",
                Some(&payload.to_string()),
            )?;
            // Конфиг строим по свежему ответу панели: только что созданному
            // пиру она присвоила ключи и адрес.
            let inbounds = list_inbounds(runner, creds)?;
            let (inbound, _) = find_awg_inbound(&inbounds)?;
            let client = find_awg_client(inbound, email)
                .ok_or_else(|| format!("AWG-пир {email} не найден в amneziawg-инбаунде"))?;
            let server = nested_json(inbound, "settings")
                .get("server")
                .cloned()
                .unwrap_or(Value::Null);
            (client, server)
        }
    };
    let conf = build_awg_conf(&creds.host, port, &server, &client, email)?;
    let link = format!(
        "vpn://{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(conf.as_bytes())
    );
    Ok(AwgPeer {
        email: email.to_string(),
        link,
    })
}

/// Состояние провижининга выхода (только чтение, без изменений).
pub fn provision_status(runner: &dyn CommandRunner, host: &str) -> Result<String, String> {
    let creds = detect_creds(runner, host)?;
    let inbounds = list_inbounds(runner, &creds)?;
    let mut lines = Vec::new();
    for (label, remark, email) in [
        ("reality", "vpn-chain-reality", REALITY_CLIENT_EMAIL),
        ("xhttp", "vpn-chain-xhttp", XHTTP_CLIENT_EMAIL),
    ] {
        match inbounds
            .iter()
            .find(|i| i.get("remark").and_then(Value::as_str) == Some(remark))
        {
            Some(inbound) => {
                let port = inbound.get("port").and_then(Value::as_u64).unwrap_or(0);
                let client = if client_exists(inbound, email) {
                    "есть"
                } else {
                    "нет"
                };
                lines.push(format!(
                    "{label}: инбаунд есть (порт {port}), клиент {email}: {client}"
                ));
            }
            None => lines.push(format!("{label}: инбаунда нет")),
        }
    }
    match find_awg_inbound(&inbounds) {
        Ok((inbound, _)) => {
            let peer = if find_awg_client(inbound, AWG_PEER_EMAIL).is_some() {
                "есть"
            } else {
                "нет"
            };
            lines.push(format!(
                "awg: amneziawg-инбаунд есть, пир {AWG_PEER_EMAIL}: {peer}"
            ));
        }
        Err(_) => lines.push("awg: amneziawg-инбаунда нет".to_string()),
    }
    let markers = ssh(
        runner,
        &creds.host,
        &format!("grep -c 'BEGIN vpn-chain-map' {SNI_MAP_PATH} || true"),
    )?;
    lines.push(format!("nginx SNI-маркеры: {}", markers.trim()));
    Ok(lines.join("\n"))
}

/// Полный провижининг выхода: инбаунды + AWG-пир + nginx + применение.
pub fn provision_exit(runner: &dyn CommandRunner, host: &str) -> Result<ProvisionReport, String> {
    let creds = detect_creds(runner, host)?;
    let reality = ensure_chain_reality(runner, &creds)?;
    let xhttp = ensure_chain_xhttp(runner, &creds)?;
    let awg = ensure_awg_peer(runner, &creds, AWG_PEER_EMAIL)?;
    ensure_nginx_map(runner, &creds, &reality, &xhttp)?;
    // В живом config.json проверяем xray-клиентов: AWG-пир живёт в настройках
    // amneziawg-инбаунда и подтверждён ответом панели выше.
    apply_and_verify(
        runner,
        &creds,
        &[reality.email.as_str(), xhttp.email.as_str()],
    )?;
    Ok(ProvisionReport {
        reality,
        xhttp,
        awg,
    })
}
