//! Разбор ссылок подключения и конфигов AmneziaWG в нормализованные пути выхода.
//!
//! Поддерживаются `vless://` (Reality и XHTTP), `vpn://` (текстовый AWG-конфиг
//! или контейнер Amnezia) и файл `.conf`. Функции чистые: при ошибке возвращается
//! [`ParseError`], никакое состояние не меняется.

use std::collections::BTreeMap;
use std::net::IpAddr;

use base64::Engine;
use flate2::{Decompress, FlushDecompress, Status};
use ipnet::IpNet;
use serde_json::Value;
use thiserror::Error;

use crate::state::{AwgPath, RealityPath, XhttpPath};

/// Нормализованный путь, извлечённый из ссылки `vless://`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VlessPath {
    Reality(RealityPath),
    Xhttp(XhttpPath),
}

/// Ошибки разбора ссылок и конфигов.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("пустой ввод")]
    EmptyInput,
    #[error("ссылка некорректна: отсутствует `://`")]
    MalformedUrl,
    #[error("неподдерживаемая схема `{0}`; ожидается `vless://` или `vpn://`")]
    UnsupportedScheme(String),

    #[error("в ссылке vless:// отсутствует uuid пользователя")]
    MissingUuid,
    #[error("в ссылке vless:// отсутствует адрес сервера")]
    MissingAddress,
    #[error("в ссылке vless:// отсутствует порт")]
    MissingPort,
    #[error("некорректный порт `{0}`")]
    InvalidPort(String),
    #[error("не задан обязательный параметр `{0}`")]
    MissingParam(&'static str),
    #[error("параметр `{param}` имеет неподдерживаемое значение `{value}`")]
    UnsupportedParam { param: &'static str, value: String },
    #[error("некорректное percent-кодирование в параметре `{0}`")]
    InvalidPercentEncoding(String),

    #[error("некорректная base64url-строка vpn://: {0}")]
    InvalidBase64(String),
    #[error("декодированный vpn:// не является UTF-8 текстом")]
    NonUtf8Config,
    #[error("некорректный PersistentKeepalive: {0}")]
    InvalidKeepalive(&'static str),
    #[error("ссылка vpn:// или её профиль превышает допустимый размер")]
    VpnLinkTooLarge,
    #[error("повреждён контейнер Amnezia в ссылке vpn://")]
    InvalidVpnContainer,
    #[error("в ссылке vpn:// нет одного полного профиля AmneziaWG; экспортируйте .conf")]
    MissingVpnAwgProfile,
    #[error("некорректный профиль AmneziaWG в ссылке vpn://")]
    InvalidVpnAwgProfile,

    #[error("строка {line}: ожидается `ключ = значение`")]
    MalformedLine { line: usize },
    #[error("строка {line}: поле вне секции [Interface] или [Peer]")]
    KeyOutsideSection { line: usize },
    #[error("строка {line}: неизвестная секция `[{name}]`")]
    UnknownSection { line: usize, name: String },
    #[error("поле `{key}` в секции [{section}] задано повторно")]
    DuplicateKey { section: &'static str, key: String },
    #[error("в конфиге AWG отсутствует секция [{0}]")]
    MissingSection(&'static str),
    #[error("конфиг AWG содержит больше одного пира; поддерживается ровно один")]
    MultiplePeers,
    #[error("в секции [{section}] не задано поле `{field}`")]
    MissingField {
        section: &'static str,
        field: &'static str,
    },
    #[error("некорректный Endpoint `{0}`; ожидается `host:port`")]
    InvalidEndpoint(String),
    #[error("поле `{field}`: ожидается число, получено `{value}`")]
    InvalidNumber { field: &'static str, value: String },
    #[error("поле `{field}`: некорректный IP/CIDR `{value}`")]
    InvalidIpNet { field: &'static str, value: String },
    #[error(
        "поле `{key}` в секции [Interface] — служебная директива wg-quick; \
         она не относится к обфускации 3.1 и в setconf не передаётся"
    )]
    WgQuickDirective { key: String },
}

/// Служебные директивы wg-quick: их применяет само окружение wg-quick, а не
/// setconf, поэтому в параметры обфускации 3.1 они попадать не должны.
const WG_QUICK_INTERFACE_KEYS: [&str; 8] = [
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "Table",
    "FwMark",
    "ListenPort",
    "SaveConfig",
];

/// Разбирает `vless://`-ссылку в Reality-путь.
pub fn parse_vless_reality(input: &str) -> Result<RealityPath, ParseError> {
    VlessLink::parse(input)?.reality()
}

/// Разбирает `vless://`-ссылку в XHTTP-путь.
pub fn parse_vless_xhttp(input: &str) -> Result<XhttpPath, ParseError> {
    VlessLink::parse(input)?.xhttp()
}

/// Разбирает `vless://`-ссылку, выбирая Reality или XHTTP по транспорту.
pub fn parse_vless(input: &str) -> Result<VlessPath, ParseError> {
    let link = VlessLink::parse(input)?;
    if link.is_xhttp() {
        link.xhttp().map(VlessPath::Xhttp)
    } else {
        link.reality().map(VlessPath::Reality)
    }
}

/// Разбирает `.conf` AmneziaWG в путь `AwgPath`.
///
/// Параметры обфускации 3.1 сохраняются как есть; `Address`, `DNS`, `MTU` и
/// `PrivateKey` выделяются в отдельные поля и не попадают в `obfuscation`,
/// то есть не передаются в `setconf` как параметры обфускации.
pub fn parse_awg_conf(input: &str) -> Result<AwgPath, ParseError> {
    if input.trim().is_empty() {
        return Err(ParseError::EmptyInput);
    }

    let mut section: Option<Section> = None;
    let mut interface = BTreeMap::new();
    let mut peer = BTreeMap::new();
    let mut saw_interface = false;
    let mut peer_sections = 0usize;

    for (index, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = name.trim();
            if name.eq_ignore_ascii_case("interface") {
                section = Some(Section::Interface);
                saw_interface = true;
            } else if name.eq_ignore_ascii_case("peer") {
                peer_sections += 1;
                if peer_sections > 1 {
                    return Err(ParseError::MultiplePeers);
                }
                section = Some(Section::Peer);
            } else {
                return Err(ParseError::UnknownSection {
                    line: index + 1,
                    name: name.to_string(),
                });
            }
            continue;
        }

        let (key, value) = line
            .split_once('=')
            .ok_or(ParseError::MalformedLine { line: index + 1 })?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() {
            return Err(ParseError::MalformedLine { line: index + 1 });
        }

        let (map, section_name) = match section {
            Some(Section::Interface) => (&mut interface, "Interface"),
            Some(Section::Peer) => (&mut peer, "Peer"),
            None => return Err(ParseError::KeyOutsideSection { line: index + 1 }),
        };
        if map.insert(key.to_string(), value.to_string()).is_some() {
            return Err(ParseError::DuplicateKey {
                section: section_name,
                key: key.to_string(),
            });
        }
    }

    if !saw_interface {
        return Err(ParseError::MissingSection("Interface"));
    }
    if peer_sections == 0 {
        return Err(ParseError::MissingSection("Peer"));
    }

    let private_key = take_field(&mut interface, "Interface", "PrivateKey")?;
    let address_value = take_field(&mut interface, "Interface", "Address")?;
    let address = parse_ip_nets(&address_value, "Address")?;
    let dns = interface
        .remove("DNS")
        .map(|value| split_list(&value))
        .unwrap_or_default();
    let mtu = match interface.remove("MTU") {
        Some(value) => Some(parse_u16(&value, "MTU")?),
        None => None,
    };
    // Служебные директивы wg-quick не обфускация: в setconf их передавать
    // нельзя, поэтому отклоняем, а не кладём в obfuscation.
    if let Some(key) = interface.keys().find(|key| is_wg_quick_key(key)) {
        return Err(ParseError::WgQuickDirective { key: key.clone() });
    }
    // Всё, что осталось в [Interface] после структурных полей, — обфускация 3.1.
    let obfuscation = interface;

    let peer_public_key = take_field(&mut peer, "Peer", "PublicKey")?;
    let preshared_key = peer
        .remove("PresharedKey")
        .filter(|value| !value.is_empty());
    let allowed_ips = match peer.remove("AllowedIPs") {
        Some(value) => parse_ip_nets(&value, "AllowedIPs")?,
        None => Vec::new(),
    };
    let endpoint = take_field(&mut peer, "Peer", "Endpoint")?;
    let (endpoint_host, endpoint_port) = split_endpoint(&endpoint)?;
    let keepalive = match peer.remove("PersistentKeepalive") {
        Some(value) => Some(value.parse().map_err(ParseError::InvalidKeepalive)?),
        None => None,
    };

    Ok(AwgPath {
        endpoint_host,
        endpoint_port,
        private_key,
        peer_public_key,
        preshared_key,
        address,
        dns,
        mtu,
        allowed_ips,
        keepalive,
        obfuscation,
    })
}

pub(crate) const MAX_VPN_LINK: usize = 2 * 1024 * 1024;
const MAX_VPN_PROFILE: usize = 1024 * 1024;

/// Декодирует текстовый AWG-конфиг или профиль из контейнера Amnezia.
pub fn parse_vpn_link(input: &str) -> Result<AwgPath, ParseError> {
    if input.len() > MAX_VPN_LINK {
        return Err(ParseError::VpnLinkTooLarge);
    }
    let input = input.trim();
    if input.is_empty() {
        return Err(ParseError::EmptyInput);
    }
    let (scheme, payload) = split_scheme(input).ok_or(ParseError::MalformedUrl)?;
    if !scheme.eq_ignore_ascii_case("vpn") {
        return Err(ParseError::UnsupportedScheme("не vpn".into()));
    }

    let payload: String = payload
        .split('#')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let payload = payload.trim_end_matches('=');
    if payload.is_empty() {
        return Err(ParseError::InvalidBase64(
            "пустая полезная нагрузка".to_string(),
        ));
    }

    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| ParseError::InvalidBase64("недопустимые символы или длина".into()))?;
    if decoded.len() > MAX_VPN_PROFILE {
        return Err(ParseError::VpnLinkTooLarge);
    }
    if decoded.starts_with(&[0]) || decoded.get(4) == Some(&0x78) && decoded.contains(&0) {
        let data = decompress_qt(&decoded)?;
        return parse_amnezia_json(&data);
    }
    let text = std::str::from_utf8(&decoded).map_err(|_| ParseError::NonUtf8Config)?;
    if text.trim_start().starts_with('{') {
        parse_amnezia_json(&decoded)
    } else {
        parse_awg_conf(text).map_err(|_| ParseError::InvalidVpnAwgProfile)
    }
}

fn decompress_qt(decoded: &[u8]) -> Result<Vec<u8>, ParseError> {
    let (header, compressed) = decoded
        .split_at_checked(4)
        .ok_or(ParseError::InvalidVpnContainer)?;
    let size = u32::from_be_bytes(header.try_into().expect("заголовок из 4 байт")) as usize;
    if size > MAX_VPN_PROFILE {
        return Err(ParseError::VpnLinkTooLarge);
    }
    let mut output = vec![0; MAX_VPN_PROFILE + 1];
    let mut zlib = Decompress::new(true);
    if !matches!(
        zlib.decompress(compressed, &mut output, FlushDecompress::Finish),
        Ok(Status::StreamEnd)
    ) || zlib.total_out() != size as u64
        || zlib.total_in() != compressed.len() as u64
    {
        return Err(ParseError::InvalidVpnContainer);
    }
    output.truncate(size);
    Ok(output)
}

fn parse_amnezia_json(data: &[u8]) -> Result<AwgPath, ParseError> {
    let root: Value = serde_json::from_slice(data).map_err(|_| ParseError::InvalidVpnContainer)?;
    amnezia_awg_profile(&root)
}

fn amnezia_awg_profile(root: &Value) -> Result<AwgPath, ParseError> {
    let missing = ParseError::MissingVpnAwgProfile;
    let containers = root["containers"].as_array().ok_or(missing)?;
    let candidates: Vec<_> = containers.iter().filter(|c| c["awg"].is_object()).collect();
    let selected: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|c| {
            c["container"].as_str().is_some()
                && c["container"].as_str() == root["defaultContainer"].as_str()
        })
        .collect();
    let [container] = (if selected.is_empty() {
        &candidates
    } else {
        &selected
    })
    .as_slice() else {
        return Err(ParseError::MissingVpnAwgProfile);
    };
    let last = &container["awg"]["last_config"];
    let profile = match last.as_str() {
        Some(text) if !text.trim_start().starts_with('{') => {
            return validate_amnezia_awg(text);
        }
        Some(text) => serde_json::from_str(text).map_err(|_| ParseError::InvalidVpnAwgProfile)?,
        None if last.is_object() => last.clone(),
        None => return Err(ParseError::MissingVpnAwgProfile),
    };
    if let Some(text) = profile["config"].as_str().filter(|s| !s.trim().is_empty()) {
        return validate_amnezia_awg(text);
    }
    let mut conf = String::from("[Interface]\n");
    let mut peer = String::from("[Peer]\n");
    for (field, key, required, is_peer) in [
        ("client_priv_key", "PrivateKey", true, false),
        ("client_ip", "Address", true, false),
        ("mtu", "MTU", false, false),
        ("server_pub_key", "PublicKey", true, true),
        ("psk_key", "PresharedKey", false, true),
        ("persistent_keep_alive", "PersistentKeepalive", false, true),
    ] {
        let output = if is_peer { &mut peer } else { &mut conf };
        let value = &profile[field];
        if required || !value.is_null() {
            let value = match value {
                Value::Number(n) if !required => n.to_string(),
                Value::String(s) => s.clone(),
                _ => return Err(ParseError::InvalidVpnAwgProfile),
            };
            if required || !value.is_empty() {
                append_awg_field(output, key, &value)?;
            }
        }
    }
    for key in [
        "Jc",
        "Jmin",
        "Jmax",
        "S1",
        "S2",
        "S3",
        "S4",
        "H1",
        "H2",
        "H3",
        "H4",
        "I1",
        "I2",
        "I3",
        "I4",
        "I5",
        "HeaderProtectionKey",
        "ContentPaddingAddition",
        "RekeyAfterTime",
        "RekeyTimeout",
        "RejectAfterTime",
        "KeepaliveTimeout",
        "MaxHandshakeAttempts",
        "RandomTrailers",
        "DisableCookies",
    ] {
        match &profile[key] {
            Value::Null => (),
            Value::String(value) => append_awg_field(&mut conf, key, value)?,
            Value::Number(n) => append_awg_field(&mut conf, key, &n.to_string())?,
            _ => return Err(ParseError::InvalidVpnAwgProfile),
        }
    }
    let dns: Vec<_> = ["dns1", "dns2"]
        .iter()
        .filter_map(|&k| root[k].as_str().filter(|s| !s.is_empty()))
        .collect();
    if !dns.is_empty() {
        append_awg_field(&mut conf, "DNS", &dns.join(", "))?;
    }
    let host = profile["hostName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| root["hostName"].as_str())
        .ok_or(ParseError::InvalidVpnAwgProfile)?;
    let port = [&profile["port"], &container["awg"]["port"]]
        .into_iter()
        .find_map(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .filter(|&p| p > 0 && p <= u16::MAX as u64)
        .ok_or(ParseError::InvalidVpnAwgProfile)?;
    let ips = profile["allowed_ips"]
        .as_array()
        .and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
        .ok_or(ParseError::InvalidVpnAwgProfile)?;
    append_awg_field(&mut peer, "Endpoint", &format!("{host}:{port}"))?;
    append_awg_field(&mut peer, "AllowedIPs", &ips.join(", "))?;
    conf.push_str(&peer);
    validate_amnezia_awg(&conf)
}

fn append_awg_field(conf: &mut String, key: &str, value: &str) -> Result<(), ParseError> {
    // Значения JSON не должны превращаться в дополнительные строки .conf.
    if value.contains(['\n', '\r', '\0']) {
        return Err(ParseError::InvalidVpnAwgProfile);
    }
    conf.push_str(key);
    conf.push_str(" = ");
    conf.push_str(value);
    conf.push('\n');
    Ok(())
}

fn validate_amnezia_awg(text: &str) -> Result<AwgPath, ParseError> {
    let path = parse_awg_conf(text).map_err(|_| ParseError::InvalidVpnAwgProfile)?;
    if path.allowed_ips.is_empty() {
        return Err(ParseError::InvalidVpnAwgProfile);
    }
    Ok(path)
}

#[derive(Clone, Copy)]
enum Section {
    Interface,
    Peer,
}

struct VlessLink {
    uuid: String,
    address: String,
    port: u16,
    params: BTreeMap<String, String>,
}

impl VlessLink {
    fn parse(input: &str) -> Result<Self, ParseError> {
        let input = input.trim();
        if input.is_empty() {
            return Err(ParseError::EmptyInput);
        }
        let (scheme, rest) = split_scheme(input).ok_or(ParseError::MalformedUrl)?;
        if !scheme.eq_ignore_ascii_case("vless") {
            return Err(ParseError::UnsupportedScheme(scheme.to_string()));
        }

        let rest = rest.split('#').next().unwrap_or(rest);
        let (authority, query) = match rest.split_once('?') {
            Some((authority, query)) => (authority, query),
            None => (rest, ""),
        };
        let (userinfo, hostport) = authority.rsplit_once('@').ok_or(ParseError::MissingUuid)?;
        if userinfo.is_empty() {
            return Err(ParseError::MissingUuid);
        }
        let (address, port) = split_host_port(hostport)?;

        Ok(Self {
            uuid: userinfo.to_string(),
            address,
            port,
            params: parse_query(query)?,
        })
    }

    fn param(&self, key: &str) -> Option<&str> {
        self.params
            .get(key)
            .map(String::as_str)
            .filter(|value| !value.is_empty())
    }

    fn require(&self, key: &'static str) -> Result<&str, ParseError> {
        self.param(key).ok_or(ParseError::MissingParam(key))
    }

    /// Транспорт ссылки: `type` — канонический ключ, `network` — его алиас.
    fn transport(&self) -> Option<(&'static str, &str)> {
        if let Some(value) = self.param("type") {
            Some(("type", value))
        } else {
            self.param("network").map(|value| ("network", value))
        }
    }

    fn is_xhttp(&self) -> bool {
        matches!(
            self.transport(),
            Some((_, transport))
                if transport.eq_ignore_ascii_case("xhttp")
                    || transport.eq_ignore_ascii_case("splithttp")
        )
    }

    fn reality(&self) -> Result<RealityPath, ParseError> {
        match self.param("security") {
            Some(security) if security.eq_ignore_ascii_case("reality") => {}
            Some(security) => {
                return Err(ParseError::UnsupportedParam {
                    param: "security",
                    value: security.to_string(),
                });
            }
            None => return Err(ParseError::MissingParam("security")),
        }
        // Reality работает только поверх raw/tcp; иначе транспорт ссылки был бы
        // молча потерян (ws/grpc/kcp в Reality-путь не переносятся).
        if let Some((param, transport)) = self.transport() {
            if !transport.eq_ignore_ascii_case("raw") && !transport.eq_ignore_ascii_case("tcp") {
                return Err(ParseError::UnsupportedParam {
                    param,
                    value: transport.to_string(),
                });
            }
        }

        Ok(RealityPath {
            address: self.address.clone(),
            port: self.port,
            uuid: self.uuid.clone(),
            server_name: self.require("sni")?.to_string(),
            public_key: self.require("pbk")?.to_string(),
            short_id: self.param("sid").unwrap_or_default().to_string(),
            fingerprint: self.param("fp").unwrap_or_default().to_string(),
            flow: self.param("flow").map(str::to_string),
        })
    }

    fn xhttp(&self) -> Result<XhttpPath, ParseError> {
        if !self.is_xhttp() {
            let value = self
                .param("type")
                .or_else(|| self.param("network"))
                .unwrap_or("tcp");
            return Err(ParseError::UnsupportedParam {
                param: "type",
                value: value.to_string(),
            });
        }

        // XHTTP бывает поверх TLS (прежний формат, отсутствие security тоже
        // допустимо) или поверх Reality (`security=reality`, нужен `pbk`).
        // Явный `security=none` (или любой другой) отклоняется, а не теряется.
        let public_key = match self.param("security") {
            None => None,
            Some(security) if security.eq_ignore_ascii_case("tls") => None,
            Some(security) if security.eq_ignore_ascii_case("reality") => {
                Some(self.require("pbk")?.to_string())
            }
            Some(security) => {
                return Err(ParseError::UnsupportedParam {
                    param: "security",
                    value: security.to_string(),
                });
            }
        };
        let short_id = if public_key.is_some() {
            self.param("sid").unwrap_or_default().to_string()
        } else {
            String::new()
        };

        let path = self.require("path")?.to_string();
        let host = self.param("host").map(str::to_string);
        let server_name = match self.param("sni") {
            Some(sni) => sni.to_string(),
            None => host.clone().ok_or(ParseError::MissingParam("sni"))?,
        };
        let host = host.unwrap_or_else(|| server_name.clone());
        let mode = self.param("mode").unwrap_or("auto").to_string();

        Ok(XhttpPath {
            address: self.address.clone(),
            port: self.port,
            uuid: self.uuid.clone(),
            server_name,
            path,
            mode,
            host,
            fingerprint: self.param("fp").unwrap_or_default().to_string(),
            public_key,
            short_id,
        })
    }
}

fn split_scheme(input: &str) -> Option<(&str, &str)> {
    input.split_once("://")
}

fn is_wg_quick_key(key: &str) -> bool {
    WG_QUICK_INTERFACE_KEYS
        .iter()
        .any(|known| key.eq_ignore_ascii_case(known))
}

fn parse_query(query: &str) -> Result<BTreeMap<String, String>, ParseError> {
    let mut params = BTreeMap::new();
    if query.is_empty() {
        return Ok(params);
    }
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, raw_value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if key.is_empty() {
            continue;
        }
        params.insert(key.to_string(), percent_decode(raw_value)?);
    }
    Ok(params)
}

fn percent_decode(input: &str) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(ParseError::InvalidPercentEncoding(input.to_string()));
            }
            let high = hex_value(bytes[index + 1])
                .ok_or_else(|| ParseError::InvalidPercentEncoding(input.to_string()))?;
            let low = hex_value(bytes[index + 2])
                .ok_or_else(|| ParseError::InvalidPercentEncoding(input.to_string()))?;
            out.push((high << 4) | low);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ParseError::InvalidPercentEncoding(input.to_string()))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn split_host_port(hostport: &str) -> Result<(String, u16), ParseError> {
    if hostport.is_empty() {
        return Err(ParseError::MissingAddress);
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, remainder) = rest.split_once(']').ok_or(ParseError::MissingPort)?;
        let port = remainder.strip_prefix(':').ok_or(ParseError::MissingPort)?;
        if host.is_empty() {
            return Err(ParseError::MissingAddress);
        }
        return Ok((host.to_string(), parse_port(port)?));
    }
    let (host, port) = hostport.rsplit_once(':').ok_or(ParseError::MissingPort)?;
    if host.is_empty() {
        return Err(ParseError::MissingAddress);
    }
    Ok((host.to_string(), parse_port(port)?))
}

fn parse_port(value: &str) -> Result<u16, ParseError> {
    let port = value
        .parse::<u16>()
        .map_err(|_| ParseError::InvalidPort(value.to_string()))?;
    if port == 0 {
        return Err(ParseError::InvalidPort(value.to_string()));
    }
    Ok(port)
}

fn take_field(
    map: &mut BTreeMap<String, String>,
    section: &'static str,
    field: &'static str,
) -> Result<String, ParseError> {
    match map.remove(field) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(ParseError::MissingField { section, field }),
    }
}

fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_ip_nets(value: &str, field: &'static str) -> Result<Vec<IpNet>, ParseError> {
    let mut nets = Vec::new();
    for item in split_list(value) {
        let net = parse_ip_net(&item).ok_or_else(|| ParseError::InvalidIpNet {
            field,
            value: item.clone(),
        })?;
        nets.push(net);
    }
    if nets.is_empty() {
        return Err(ParseError::InvalidIpNet {
            field,
            value: value.to_string(),
        });
    }
    Ok(nets)
}

fn parse_ip_net(value: &str) -> Option<IpNet> {
    if let Ok(net) = value.parse::<IpNet>() {
        return Some(net);
    }
    let ip = value.parse::<IpAddr>().ok()?;
    let prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    IpNet::new(ip, prefix).ok()
}

fn parse_u16(value: &str, field: &'static str) -> Result<u16, ParseError> {
    value.parse::<u16>().map_err(|_| ParseError::InvalidNumber {
        field,
        value: value.to_string(),
    })
}

fn split_endpoint(value: &str) -> Result<(String, u16), ParseError> {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (host, remainder) = rest
            .split_once(']')
            .ok_or_else(|| ParseError::InvalidEndpoint(value.to_string()))?;
        let port = remainder
            .strip_prefix(':')
            .ok_or_else(|| ParseError::InvalidEndpoint(value.to_string()))?;
        (host, port)
    } else {
        value
            .rsplit_once(':')
            .ok_or_else(|| ParseError::InvalidEndpoint(value.to_string()))?
    };
    if host.is_empty() {
        return Err(ParseError::InvalidEndpoint(value.to_string()));
    }
    let port = parse_port(port).map_err(|_| ParseError::InvalidEndpoint(value.to_string()))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALITY_LINK: &str = include_str!("../tests/fixtures/vless-reality.txt");
    const XHTTP_LINK: &str = include_str!("../tests/fixtures/vless-xhttp.txt");
    const AWG_CONF: &str = include_str!("../tests/fixtures/awg.conf");
    const AWG_VPN_CONF: &str = include_str!("../tests/fixtures/awg-vpn.conf");
    const VPN_LINK: &str = include_str!("../tests/fixtures/vpn-link.txt");
    const REALITY_PUBLIC_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn vpn_url(data: &[u8]) -> String {
        format!(
            "vpn://{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
        )
    }

    fn qt_pack(data: &[u8], size: u32) -> Vec<u8> {
        use std::io::Write;
        let mut zlib = flate2::write::ZlibEncoder::new(
            size.to_be_bytes().to_vec(),
            flate2::Compression::fast(),
        );
        zlib.write_all(data).unwrap();
        zlib.finish().unwrap()
    }

    #[test]
    fn amnezia_json_and_qt_profiles_match_conf() {
        let profile = serde_json::json!({"containers": [{"container":"amnezia-awg", "awg": {
            "last_config": serde_json::json!({"config":AWG_CONF}).to_string()
        }}]})
        .to_string();
        let expected = parse_awg_conf(AWG_CONF).unwrap();
        assert_eq!(
            parse_vpn_link(&vpn_url(profile.as_bytes())).unwrap(),
            expected
        );
        assert_eq!(
            parse_vpn_link(&vpn_url(&qt_pack(profile.as_bytes(), profile.len() as u32))).unwrap(),
            expected
        );
    }

    #[test]
    fn rejects_damaged_and_oversized_qt_profiles() {
        use ParseError::{InvalidVpnContainer, VpnLinkTooLarge};
        let packed = qt_pack(b"{}", 2);
        for damaged in [
            &packed[..packed.len() - 1],
            &[0, 0, 0][..],
            &qt_pack(b"{}", 1),
        ] {
            assert_eq!(parse_vpn_link(&vpn_url(damaged)), Err(InvalidVpnContainer));
        }
        assert_eq!(
            parse_vpn_link(&vpn_url(&qt_pack(b"{}", MAX_VPN_PROFILE as u32 + 1))),
            Err(VpnLinkTooLarge)
        );
        let bomb = qt_pack(&vec![b' '; MAX_VPN_PROFILE + 2], 1);
        assert_eq!(parse_vpn_link(&vpn_url(&bomb)), Err(InvalidVpnContainer));
        assert_eq!(
            parse_vpn_link(&" ".repeat(MAX_VPN_LINK + 1)),
            Err(VpnLinkTooLarge)
        );
    }

    #[test]
    fn extracts_structured_awg_fields_and_preserves_obfuscation() {
        let mut profile = serde_json::json!({"containers":[{"container":"amnezia-awg","awg":{"last_config": {
            "client_priv_key":"test-private", "client_ip":"192.0.2.2/32", "mtu":1420,
            "server_pub_key":"test-public", "psk_key":"test-psk", "hostName":"exit.example.net", "port":443,
            "allowed_ips":["0.0.0.0/0","::/0"], "persistent_keep_alive":"25", "Jc":4,
            "H1":"12345-12346", "I1":"<b 0xaaff>", "HeaderProtectionKey":"test-header"
        }}}], "dns1":"192.0.2.53"});
        let expected = parse_awg_conf("[Interface]\nPrivateKey = test-private\nAddress = 192.0.2.2/32\nMTU = 1420\nDNS = 192.0.2.53\nJc = 4\nH1 = 12345-12346\nI1 = <b 0xaaff>\nHeaderProtectionKey = test-header\n[Peer]\nPublicKey = test-public\nPresharedKey = test-psk\nEndpoint = exit.example.net:443\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25").unwrap();
        assert_eq!(amnezia_awg_profile(&profile).unwrap(), expected);
        let mut other = profile["containers"][0].clone();
        other["container"] = "amnezia-awg-other".into();
        profile["containers"].as_array_mut().unwrap().push(other);
        assert_eq!(
            amnezia_awg_profile(&profile),
            Err(ParseError::MissingVpnAwgProfile)
        );
        profile["defaultContainer"] = "amnezia-awg".into();
        assert_eq!(amnezia_awg_profile(&profile).unwrap(), expected);
        profile["containers"][0]["awg"]["last_config"]["client_priv_key"] = "test\nJc = 5".into();
        assert_eq!(
            amnezia_awg_profile(&profile),
            Err(ParseError::InvalidVpnAwgProfile)
        );
        assert_eq!(
            parse_vpn_link(&vpn_url(
                br#"{"containers":[{"container":"amnezia-wireguard","wireguard":{}}]}"#
            )),
            Err(ParseError::MissingVpnAwgProfile)
        );
    }

    #[test]
    fn parses_reality_link_from_fixture() {
        let path = parse_vless_reality(REALITY_LINK).unwrap();
        assert_eq!(path.address, "exit.example.net");
        assert_eq!(path.port, 443);
        assert_eq!(path.uuid, "11111111-1111-1111-1111-111111111111");
        assert_eq!(path.server_name, "www.example.com");
        assert_eq!(path.public_key, REALITY_PUBLIC_KEY);
        assert_eq!(path.short_id, "ab12");
        assert_eq!(path.fingerprint, "chrome");
        assert_eq!(path.flow.as_deref(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn parses_xhttp_link_from_fixture() {
        let path = parse_vless_xhttp(XHTTP_LINK).unwrap();
        assert_eq!(path.address, "exit.example.net");
        assert_eq!(path.port, 8443);
        assert_eq!(path.uuid, "22222222-2222-2222-2222-222222222222");
        assert_eq!(path.server_name, "cdn.example.com");
        assert_eq!(path.path, "/xhttp");
        assert_eq!(path.mode, "auto");
        assert_eq!(path.host, "cdn.example.com");
        assert_eq!(path.fingerprint, "chrome");
    }

    #[test]
    fn dispatches_vless_by_transport() {
        assert!(matches!(
            parse_vless(REALITY_LINK).unwrap(),
            VlessPath::Reality(path) if path.port == 443
        ));
        assert!(matches!(
            parse_vless(XHTTP_LINK).unwrap(),
            VlessPath::Xhttp(path) if path.path == "/xhttp"
        ));
    }

    #[test]
    fn reality_without_public_key_returns_error() {
        let link = REALITY_LINK.replace(&format!("&pbk={REALITY_PUBLIC_KEY}"), "");
        assert_eq!(
            parse_vless_reality(&link).unwrap_err(),
            ParseError::MissingParam("pbk")
        );
    }

    #[test]
    fn reality_without_sni_returns_error() {
        let link = REALITY_LINK.replace("&sni=www.example.com", "");
        assert_eq!(
            parse_vless_reality(&link).unwrap_err(),
            ParseError::MissingParam("sni")
        );
    }

    #[test]
    fn vless_without_uuid_returns_error() {
        let error = parse_vless_reality(
            "vless://exit.example.net:443?security=reality&sni=www.example.com&pbk=key",
        )
        .unwrap_err();
        assert_eq!(error, ParseError::MissingUuid);
    }

    #[test]
    fn vless_with_invalid_port_returns_error() {
        let error = parse_vless_reality(
            "vless://uuid@exit.example.net:70000?security=reality&sni=www.example.com&pbk=key",
        )
        .unwrap_err();
        assert_eq!(error, ParseError::InvalidPort("70000".to_string()));
    }

    #[test]
    fn reality_with_non_raw_transport_rejected() {
        let link = REALITY_LINK.replace("type=tcp", "type=ws");
        assert_eq!(
            parse_vless_reality(&link).unwrap_err(),
            ParseError::UnsupportedParam {
                param: "type",
                value: "ws".to_string(),
            }
        );
        // `network` — алиас `type`; не-raw транспорт отклоняется так же.
        let link = REALITY_LINK.replace("type=tcp", "network=grpc");
        assert_eq!(
            parse_vless_reality(&link).unwrap_err(),
            ParseError::UnsupportedParam {
                param: "network",
                value: "grpc".to_string(),
            }
        );
    }

    #[test]
    fn reality_without_transport_param_is_accepted() {
        let link = REALITY_LINK.replace("type=tcp&", "");
        assert_eq!(
            parse_vless_reality(&link).unwrap(),
            parse_vless_reality(REALITY_LINK).unwrap()
        );
    }

    #[test]
    fn xhttp_with_security_none_rejected() {
        let link = XHTTP_LINK.replace("security=tls", "security=none");
        assert_eq!(
            parse_vless_xhttp(&link).unwrap_err(),
            ParseError::UnsupportedParam {
                param: "security",
                value: "none".to_string(),
            }
        );
    }

    #[test]
    fn xhttp_without_security_param_is_accepted() {
        let link = XHTTP_LINK.replace("security=tls&", "");
        assert_eq!(parse_vless_xhttp(&link).unwrap().path, "/xhttp");
    }

    #[test]
    fn xhttp_with_security_reality_parses_reality_params() {
        let link = "vless://22222222-2222-2222-2222-222222222222@exit.example.net:443?type=xhttp&security=reality&sni=www.twitch.tv&fp=chrome&pbk=REALITY_PUB&sid=ab12&path=%2Fvpn-chain-xhttp&mode=auto#vpn-chain-xhttp";
        let path = parse_vless_xhttp(link).expect("xhttp reality");
        assert_eq!(path.server_name, "www.twitch.tv");
        assert_eq!(path.public_key.as_deref(), Some("REALITY_PUB"));
        assert_eq!(path.short_id, "ab12");
        assert_eq!(path.path, "/vpn-chain-xhttp");
        assert_eq!(path.mode, "auto");
    }

    #[test]
    fn xhttp_reality_without_pbk_returns_error() {
        let link = "vless://22222222-2222-2222-2222-222222222222@exit.example.net:443?type=xhttp&security=reality&sni=www.twitch.tv&path=%2Fxhttp";
        assert_eq!(
            parse_vless_xhttp(link).unwrap_err(),
            ParseError::MissingParam("pbk")
        );
    }

    #[test]
    fn xhttp_without_path_returns_error() {
        let link = XHTTP_LINK.replace("&path=%2Fxhttp", "");
        assert_eq!(
            parse_vless_xhttp(&link).unwrap_err(),
            ParseError::MissingParam("path")
        );
    }

    #[test]
    fn unsupported_scheme_returns_error() {
        assert_eq!(
            parse_vless_reality("vmess://uuid@exit.example.net:443").unwrap_err(),
            ParseError::UnsupportedScheme("vmess".to_string())
        );
    }

    #[test]
    fn parses_awg_conf_from_fixture() {
        let path = parse_awg_conf(AWG_CONF).unwrap();
        assert_eq!(path.endpoint_host, "exit.example.net");
        assert_eq!(path.endpoint_port, 443);
        assert_eq!(path.private_key, "example-private-key");
        assert_eq!(path.peer_public_key, "example-peer-public-key");
        assert_eq!(path.preshared_key.as_deref(), Some("example-preshared-key"));
        assert_eq!(
            path.address,
            vec![
                "10.8.0.2/32".parse::<IpNet>().unwrap(),
                "fd00::2/128".parse::<IpNet>().unwrap(),
            ]
        );
        assert_eq!(path.dns, vec!["1.1.1.1", "8.8.8.8"]);
        assert_eq!(path.mtu, Some(1280));
        assert_eq!(path.allowed_ips.len(), 2);
        assert_eq!(path.keepalive, Some(25.into()));

        assert_eq!(path.obfuscation.get("Jc").map(String::as_str), Some("4"));
        assert_eq!(path.obfuscation.get("Jmin").map(String::as_str), Some("10"));
        assert_eq!(
            path.obfuscation.get("I1").map(String::as_str),
            Some("<b 0xdeadbeef>")
        );
        assert_eq!(
            path.obfuscation
                .get("HeaderProtectionKey")
                .map(String::as_str),
            Some("example-header-protection-key")
        );
        for field in ["PrivateKey", "Address", "DNS", "MTU"] {
            assert!(
                !path.obfuscation.contains_key(field),
                "поле {field} не должно попадать в параметры обфускации/setconf"
            );
        }
    }

    #[test]
    fn awg_conf_with_wg_quick_directive_rejected() {
        for key in WG_QUICK_INTERFACE_KEYS {
            let conf = AWG_CONF.replace("MTU = 1280", &format!("MTU = 1280\n{key} = value"));
            assert_eq!(
                parse_awg_conf(&conf).unwrap_err(),
                ParseError::WgQuickDirective {
                    key: key.to_string(),
                },
                "служебная директива {key} должна отклоняться"
            );
        }
    }

    #[test]
    fn awg_conf_without_endpoint_returns_error() {
        let conf = AWG_CONF.replace("Endpoint = exit.example.net:443", "");
        assert_eq!(
            parse_awg_conf(&conf).unwrap_err(),
            ParseError::MissingField {
                section: "Peer",
                field: "Endpoint",
            }
        );
    }

    #[test]
    fn awg_conf_without_interface_section_returns_error() {
        let error = parse_awg_conf("[Peer]\nPublicKey = key\nEndpoint = host:443\n").unwrap_err();
        assert_eq!(error, ParseError::MissingSection("Interface"));
    }

    #[test]
    fn awg_conf_with_multiple_peers_rejected() {
        let conf = format!("{AWG_CONF}\n[Peer]\nPublicKey = second\nEndpoint = host:443\n");
        assert_eq!(
            parse_awg_conf(&conf).unwrap_err(),
            ParseError::MultiplePeers
        );
    }

    #[test]
    fn keepalive_range_survives_conf_and_premium_link_to_setconf() {
        let conf = AWG_CONF.replace("PersistentKeepalive = 25", "PersistentKeepalive = 25-35");
        let path = parse_awg_conf(&conf).unwrap();
        let container = serde_json::json!({"containers": [{"awg": {
            "last_config": {"config": conf}
        }}]});
        let link = vpn_url(container.to_string().as_bytes());
        assert_eq!(parse_vpn_link(&link).unwrap(), path);
        assert!(crate::awg::exit_setconf(&path)
            .lines()
            .any(|line| line == "PersistentKeepalive = 25-35"));
        let invalid = conf.replace("25-35", "35-25");
        assert!(matches!(
            parse_awg_conf(&invalid),
            Err(ParseError::InvalidKeepalive(_))
        ));
    }

    #[test]
    fn parses_vpn_link_from_fixture() {
        let decoded = parse_vpn_link(VPN_LINK).unwrap();
        let expected = parse_awg_conf(AWG_VPN_CONF).unwrap();
        assert_eq!(decoded, expected);
        assert_eq!(decoded.endpoint_host, "vpn.example.net");
        assert_eq!(decoded.obfuscation.get("Jc").map(String::as_str), Some("4"));
    }

    #[test]
    fn vpn_link_with_invalid_base64_returns_error() {
        assert!(matches!(
            parse_vpn_link("vpn://not-valid-***").unwrap_err(),
            ParseError::InvalidBase64(_)
        ));
    }

    #[test]
    fn vpn_link_with_non_utf8_payload_returns_error() {
        assert_eq!(
            parse_vpn_link("vpn://__4").unwrap_err(),
            ParseError::NonUtf8Config
        );
    }
}
