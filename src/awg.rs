//! Генерация конфигов AmneziaWG 3.1 для серверного входа и клиентских выходов.
//!
//! Функции чистые: на входе [`State`]/[`AwgPath`], на выходе текст конфига.
//! Параметры обфускации переносятся из состояния без изменений. Address, DNS,
//! MTU и служебные директивы wg-quick отделяются от `awg setconf` — их
//! применяет окружение (`ip addr`, `ip link`), а не setconf (семантика
//! `awg-quick strip`).

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::state::{AwgPath, State, StateError};

/// Директивы окружения wg-quick: в `awg setconf` не передаются.
const WG_QUICK_INTERFACE_KEYS: [&str; 10] = [
    "Address",
    "DNS",
    "MTU",
    "Table",
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "SaveConfig",
    "FwMark",
];

/// Ошибки генерации AWG-конфигов.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AwgConfigError {
    #[error("невалидное состояние: {0}")]
    InvalidState(#[from] StateError),
    #[error("в состоянии нет параметров AWG-входа")]
    MissingEntranceAwg,
    #[error("пользователь `{0}` не найден в состоянии")]
    UserNotFound(String),
    #[error("некорректный ключ AWG: ожидался base64 ровно из 32 байт")]
    InvalidKey,
}

/// DNS туннеля по умолчанию: RU-резолвер (тот же, что в рендере для geoip:ru),
/// чтобы RU-сайты резолвились в RU-CDN и шли напрямую.
pub const DEFAULT_TUNNEL_DNS: IpAddr = IpAddr::V4(Ipv4Addr::new(77, 88, 8, 8));
/// AllowedIPs клиента по умолчанию: весь трафик в туннель — разделение
/// RU/заблокированное делает роутинг на входе (private/RU/списки/пины).
pub const DEFAULT_TUNNEL_ALLOWED_IPS: &str = "0.0.0.0/0";
/// PersistentKeepalive по умолчанию: вход за NAT и у ISP-фильтров без него
/// теряет пир.
pub const DEFAULT_TUNNEL_KEEPALIVE_SECS: u16 = 25;

/// Ключ x25519 из base64 (32 байта).
///
/// Допускается base64 без выравнивания: `xray x25519` выдаёт приватный ключ
/// Reality входа ровно в таком виде (43 символа без `=`), а `x25519_public`
/// выводит из него `pbk` для ссылки подписки (M5).
fn decode_key(value: &str) -> Result<[u8; 32], AwgConfigError> {
    let trimmed = value.trim();
    let padded = match trimmed.len() {
        43 if !trimmed.contains('=') => format!("{trimmed}="),
        _ => trimmed.to_string(),
    };
    let bytes = BASE64
        .decode(padded)
        .map_err(|_| AwgConfigError::InvalidKey)?;
    let array: [u8; 32] = bytes.try_into().map_err(|_| AwgConfigError::InvalidKey)?;
    Ok(array)
}

/// base64url → обычные 32 байта ключа x25519.
///
/// Xray (v26.11.9) печатает ключи Reality в base64url без выравнивания:
/// `xray x25519` выдаёт `-`/`_` вместо `+`/`/` (видно по `PrivateKey:`/
/// `Password (PublicKey):`). AmneziaWG и состояние AWG-ключей используют
/// каноничный base64, поэтому оба алфавита принимаются здесь, а наружу
/// Reality-ключи отдаются в url-safe (`reality_public_key`).
fn decode_key_any_alphabet(value: &str) -> Result<[u8; 32], AwgConfigError> {
    let trimmed = value.trim();
    let standard: String = trimmed
        .chars()
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    decode_key(&standard)
}

/// Публичный ключ Reality (`pbk`) из приватного ключа входа: url-safe base64
/// без выравнивания — ровно в том начертании, которое печатает `xray x25519` и
/// которое принимают клиенты Xray.
pub fn reality_public_key(private_key: &str) -> Result<String, AwgConfigError> {
    use base64::{engine::general_purpose::URL_SAFE, Engine as _};

    let secret = StaticSecret::from(decode_key_any_alphabet(private_key)?);
    Ok(URL_SAFE
        .encode(PublicKey::from(&secret).as_bytes())
        .trim_end_matches('=')
        .to_string())
}

/// Публичный ключ x25519 из приватного (оба — base64). Чистая операция:
/// нужен, чтобы не хранить публичный ключ входа в состоянии. Принимает и
/// каноничный base64, и url-safe (ключи Xray).
pub fn x25519_public(private_key: &str) -> Result<String, AwgConfigError> {
    let secret = StaticSecret::from(decode_key_any_alphabet(private_key)?);
    Ok(BASE64.encode(PublicKey::from(&secret).as_bytes()))
}

/// Проверить формат ключа AWG (base64 ровно 32 байта) и вернуть trimmed
/// значение — для публичных ключей, которые приносит клиент.
pub fn normalize_key(value: &str) -> Result<String, AwgConfigError> {
    let trimmed = value.trim();
    decode_key(trimmed)?;
    Ok(trimmed.to_string())
}

/// Новая пара ключей AWG: (приватный, публичный) в base64.
pub fn generate_awg_keypair() -> Result<(String, String), AwgConfigError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|_| AwgConfigError::InvalidKey)?;
    let secret = StaticSecret::from(bytes);
    Ok((
        BASE64.encode(bytes),
        BASE64.encode(PublicKey::from(&secret).as_bytes()),
    ))
}

/// Клиентский конфиг AmneziaWG для подключения к **входу** (wg-quick-формат,
/// импортируется в приложение целиком — в отличие от `entrance_setconf`, куда
/// Address/DNS/MTU намеренно не попадают).
///
/// `client_private_key` — приватный ключ клиента (выпущенный сервером или
/// сгенерированный на клиенте); публичный ключ сервера выводится из
/// `entrance.awg.private_key`, приватный ключ входа в вывод не попадает.
pub fn entrance_client_config(
    state: &State,
    user_name: &str,
    client_private_key: &str,
    dns: IpAddr,
    allowed_ips: &str,
    keepalive_secs: u16,
) -> Result<String, AwgConfigError> {
    state.validate()?;
    let inbound = state
        .entrance
        .awg
        .as_ref()
        .ok_or(AwgConfigError::MissingEntranceAwg)?;
    let user = state
        .users
        .iter()
        .find(|user| user.name == user_name)
        .ok_or_else(|| AwgConfigError::UserNotFound(user_name.to_string()))?;
    // Проверка заодно валидирует ключ клиента (иначе конфиг был бы битым).
    let client_public = x25519_public(client_private_key)?;
    if !client_public.eq_ignore_ascii_case(user.awg_public_key.trim()) {
        return Err(AwgConfigError::InvalidKey);
    }
    let server_public = x25519_public(&inbound.private_key)?;

    let mut out = String::new();
    out.push_str(
        "[Interface]
",
    );
    writeln!(out, "PrivateKey = {}", client_private_key.trim()).expect("запись в String");
    // Маска — из подсети входа: приложение требует префикс, а состояние
    // хранит адрес хоста.
    writeln!(
        out,
        "Address = {}/{}",
        user.awg_address,
        inbound.subnet.prefix_len()
    )
    .expect("запись в String");
    writeln!(out, "DNS = {dns}").expect("запись в String");
    writeln!(out, "MTU = {}", inbound.mtu).expect("запись в String");
    write_obfuscation(&mut out, inbound);

    out.push_str(
        "
[Peer]
",
    );
    writeln!(out, "PublicKey = {server_public}").expect("запись в String");
    writeln!(out, "AllowedIPs = {allowed_ips}").expect("запись в String");
    writeln!(
        out,
        "Endpoint = {}",
        format_endpoint(&state.entrance.domain, inbound.listen_port)
    )
    .expect("запись в String");
    writeln!(out, "PersistentKeepalive = {keepalive_secs}").expect("запись в String");
    Ok(out)
}

/// Параметры входа для случая «ключи сгенерированы на клиенте»: то, что
/// вводят руками в приложении. Секретов нет ни в каком виде.
pub fn entrance_client_params(
    state: &State,
    user_name: &str,
    dns: IpAddr,
) -> Result<String, AwgConfigError> {
    state.validate()?;
    let inbound = state
        .entrance
        .awg
        .as_ref()
        .ok_or(AwgConfigError::MissingEntranceAwg)?;
    let user = state
        .users
        .iter()
        .find(|user| user.name == user_name)
        .ok_or_else(|| AwgConfigError::UserNotFound(user_name.to_string()))?;
    let server_public = x25519_public(&inbound.private_key)?;

    let mut out = String::new();
    out.push_str("Сервер (PublicKey) : ");
    writeln!(out, "{server_public}").expect("запись в String");
    writeln!(
        out,
        "Endpoint           : {}",
        format_endpoint(&state.entrance.domain, inbound.listen_port)
    )
    .expect("запись в String");
    writeln!(
        out,
        "Address (туннель)  : {}/{}",
        user.awg_address,
        inbound.subnet.prefix_len()
    )
    .expect("запись в String");
    writeln!(out, "AllowedIPs         : {DEFAULT_TUNNEL_ALLOWED_IPS}").expect("запись в String");
    writeln!(out, "DNS                : {dns}").expect("запись в String");
    writeln!(out, "MTU                : {}", inbound.mtu).expect("запись в String");
    writeln!(out, "PersistentKeepalive: {DEFAULT_TUNNEL_KEEPALIVE_SECS}").expect("запись в String");
    out.push_str("Обфускация 3.1     :");
    if inbound.obfuscation.is_empty() {
        out.push_str(
            " нет параметров
",
        );
    } else {
        out.push('\n');
        for (key, value) in &inbound.obfuscation {
            writeln!(out, "  {key} = {value}").expect("запись в String");
        }
    }
    Ok(out)
}

/// Параметры обфускации 3.1 в формате конфига (порядок — из BTreeMap,
/// байт-в-байт по значениям).
fn write_obfuscation(out: &mut String, inbound: &crate::state::AwgInbound) {
    for (key, value) in &inbound.obfuscation {
        writeln!(out, "{key} = {value}").expect("запись в String");
    }
}

/// Генерирует содержимое `awg setconf` для серверного входа.
///
/// В конфиге только Interface (PrivateKey, ListenPort, обфускация) и Peer на
/// каждого пользователя (PublicKey, AllowedIPs=ip/32). Address/DNS/MTU в
/// setconf не передаются — их назначает apply через `ip addr`/`ip link`.
pub fn entrance_setconf(state: &State) -> Result<String, AwgConfigError> {
    state.validate()?;
    let inbound = state
        .entrance
        .awg
        .as_ref()
        .ok_or(AwgConfigError::MissingEntranceAwg)?;

    let mut out = String::new();
    out.push_str("[Interface]\n");
    writeln!(out, "PrivateKey = {}", inbound.private_key).expect("запись в String");
    writeln!(out, "ListenPort = {}", inbound.listen_port).expect("запись в String");
    for (key, value) in &inbound.obfuscation {
        writeln!(out, "{key} = {value}").expect("запись в String");
    }
    for user in &state.users {
        // Отключённая учётка (M5) выпадает из пира, но сохраняет ключ и адрес
        // в state: включение возвращает её без ротации identity.
        if !user.enabled {
            continue;
        }
        out.push_str("\n[Peer]\n");
        writeln!(out, "PublicKey = {}", user.awg_public_key).expect("запись в String");
        writeln!(out, "AllowedIPs = {}", peer_allowed_ips(user.awg_address))
            .expect("запись в String");
    }
    // Обфускация задаётся пользователем: служебные директивы wg-quick
    // (Address/DNS/MTU/PreUp/…) не должны попасть в setconf даже при ошибке
    // в state — вход защищён так же, как выход.
    Ok(strip_for_setconf(&out))
}

/// Генерирует полный клиентский конфиг выхода (формат wg-quick) из пути.
pub fn exit_config(path: &AwgPath) -> String {
    let mut out = String::new();
    out.push_str("[Interface]\n");
    writeln!(out, "PrivateKey = {}", path.private_key).expect("запись в String");
    if !path.address.is_empty() {
        let addresses: Vec<String> = path.address.iter().map(ToString::to_string).collect();
        writeln!(out, "Address = {}", addresses.join(", ")).expect("запись в String");
    }
    if !path.dns.is_empty() {
        writeln!(out, "DNS = {}", path.dns.join(", ")).expect("запись в String");
    }
    if let Some(mtu) = path.mtu {
        writeln!(out, "MTU = {mtu}").expect("запись в String");
    }
    for (key, value) in &path.obfuscation {
        writeln!(out, "{key} = {value}").expect("запись в String");
    }

    out.push_str("\n[Peer]\n");
    writeln!(out, "PublicKey = {}", path.peer_public_key).expect("запись в String");
    if let Some(preshared_key) = &path.preshared_key {
        writeln!(out, "PresharedKey = {preshared_key}").expect("запись в String");
    }
    if !path.allowed_ips.is_empty() {
        let allowed: Vec<String> = path.allowed_ips.iter().map(ToString::to_string).collect();
        writeln!(out, "AllowedIPs = {}", allowed.join(", ")).expect("запись в String");
    }
    writeln!(
        out,
        "Endpoint = {}",
        format_endpoint(&path.endpoint_host, path.endpoint_port)
    )
    .expect("запись в String");
    if let Some(keepalive) = path.keepalive {
        writeln!(out, "PersistentKeepalive = {keepalive}").expect("запись в String");
    }
    out
}

/// Готовит клиентский конфиг выхода для `awg setconf`: без Address/DNS/MTU и
/// служебных директив wg-quick. Обфускация 3.1 сохраняется байт-в-байт.
pub fn exit_setconf(path: &AwgPath) -> String {
    strip_for_setconf(&exit_config(path))
}

/// Удаляет из конфига директивы, которые применяет wg-quick, а не setconf.
///
/// Секции и остальные поля сохраняются; ListenPort не удаляется — для
/// серверного входа это параметр интерфейса, а не служебная директива.
pub fn strip_for_setconf(config: &str) -> String {
    let mut out = String::new();
    let mut section = "";
    for raw in config.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(['[', ']']);
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if section.eq_ignore_ascii_case("interface") {
            if let Some((key, _)) = line.split_once('=') {
                let key = key.trim();
                if WG_QUICK_INTERFACE_KEYS
                    .iter()
                    .any(|known| key.eq_ignore_ascii_case(known))
                {
                    continue;
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// AllowedIPs пира входа: один адрес с полной маской.
fn peer_allowed_ips(address: IpAddr) -> String {
    match address {
        IpAddr::V4(_) => format!("{address}/32"),
        IpAddr::V6(_) => format!("{address}/128"),
    }
}

/// Endpoint в формате конфига; IPv6-хост заключается в скобки.
fn format_endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::parsers::parse_awg_conf;
    use crate::state::{AwgInbound, DefaultRoute, Entrance, Panel, Probes, RealityInbound, User};

    const AWG_CONF: &str = include_str!("../tests/fixtures/awg.conf");

    fn user(id: u64, name: &str, public_key: &str, address: &str) -> User {
        User {
            id,
            name: name.to_string(),
            reality_uuid: format!("uuid-{name}"),
            awg_public_key: public_key.to_string(),
            awg_address: address.parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }
    }

    fn state_with_users() -> State {
        State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: "entrance-private-key".to_string(),
                    short_ids: vec![String::new()],
                    dest: "127.0.0.1:8443".to_string(),
                },
                awg: Some(AwgInbound {
                    private_key: "entrance-awg-private-key".to_string(),
                    listen_port: 443,
                    subnet: "10.9.0.0/24".parse().unwrap(),
                    mtu: 1280,
                    obfuscation: BTreeMap::from([
                        ("Jc".to_string(), "4".to_string()),
                        ("Jmin".to_string(), "10".to_string()),
                        ("Jmax".to_string(), "50".to_string()),
                        ("S1".to_string(), "64".to_string()),
                        ("H1".to_string(), "123456789".to_string()),
                    ]),
                }),
                ru_egress_ip: None,
            },
            users: vec![
                user(1, "alice", "awg-alice", "10.9.0.2"),
                user(2, "bob", "awg-bob", "10.9.0.3"),
            ],
            exits: Vec::new(),
            pins: Vec::new(),
            custom_direct: Vec::new(),
            custom_blocked: Vec::new(),
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 3,
                timeout: "10s".to_string(),
            },
            default_route: DefaultRoute::Balancer,
            panel: Panel::default(),
        }
    }

    /// Состояние с настоящими base64-ключами (для функций вывода/генерации).
    /// Приватный ключ входа — вектор Alice из RFC 7748.
    fn state_with_real_keys() -> State {
        let mut state = state_with_users();
        state.entrance.awg.as_mut().unwrap().private_key = ALICE_PRIVATE.to_string();
        // каждому пользователю — своя пара (дубли ключей валидация отвергает)
        for user in &mut state.users {
            user.awg_public_key = generate_awg_keypair().unwrap().1;
        }
        state
    }

    const ALICE_PRIVATE: &str = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo=";
    const ALICE_PUBLIC: &str = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo=";

    #[test]
    fn x25519_public_matches_rfc7748_vector() {
        assert_eq!(x25519_public(ALICE_PRIVATE).unwrap(), ALICE_PUBLIC);
        // пробелы/переносы в ключе не ломают вывод
        assert_eq!(
            x25519_public(&format!(" {ALICE_PRIVATE}\n")).unwrap(),
            ALICE_PUBLIC
        );
        assert_eq!(
            x25519_public("не-ключ").unwrap_err(),
            AwgConfigError::InvalidKey
        );
        assert_eq!(
            x25519_public(&BASE64.encode([7u8; 31])).unwrap_err(),
            AwgConfigError::InvalidKey
        );
    }

    #[test]
    fn reality_public_key_is_url_safe_and_unpadded() {
        use base64::engine::general_purpose::URL_SAFE;
        // 32 байта 0xff: в каноничном base64 это одни `/`, в url-safe — `_`
        let private_urlsafe = URL_SAFE
            .encode([0xffu8; 32])
            .trim_end_matches('=')
            .to_string();
        assert!(private_urlsafe.contains('_') && !private_urlsafe.contains('/'));
        let public = reality_public_key(&private_urlsafe).expect("pbk");
        // начертание как у `xray x25519`: без `=`, без `+` и `/`
        assert!(!public.contains('='), "{public}");
        assert!(!public.contains('+') && !public.contains('/'), "{public}");
        assert_eq!(public.len(), 43);
        // тот же ключ в каноничном base64 даёт тот же pbk
        let private_std = BASE64.encode([0xffu8; 32]);
        assert_eq!(reality_public_key(&private_std).unwrap(), public);
        // и x25519_public (AWG-начертание) читает оба алфавита
        assert_eq!(
            x25519_public(&private_urlsafe).unwrap(),
            x25519_public(&private_std).unwrap()
        );
    }

    #[test]
    fn x25519_public_accepts_unpadded_base64() {
        // Реальный случай RU-входа: `xray x25519` печатает приватный ключ
        // Reality без выравнивания (43 символа).
        let (unpadded, _) = generate_awg_keypair().unwrap();
        let stripped = unpadded.trim_end_matches('=').to_string();
        assert_eq!(stripped.len(), 43);
        assert_eq!(
            x25519_public(&stripped).unwrap(),
            x25519_public(&unpadded).unwrap()
        );
        // мусор остаётся мусором
        assert!(x25519_public("AAAA").is_err());
        assert!(x25519_public(&"A".repeat(42)).is_err());
    }

    #[test]
    fn generated_keypair_is_consistent_and_fresh() {
        let (private_a, public_a) = generate_awg_keypair().unwrap();
        let (private_b, public_b) = generate_awg_keypair().unwrap();
        assert_eq!(x25519_public(&private_a).unwrap(), public_a);
        assert_ne!(private_a, private_b, "пары не должны повторяться");
        assert_ne!(public_a, public_b);
    }

    #[test]
    fn entrance_client_config_has_all_client_fields_and_no_server_secret() {
        let mut state = state_with_real_keys();
        let (client_private, _) = generate_awg_keypair().unwrap();
        state.users[0].awg_public_key = x25519_public(&client_private).unwrap();
        let config = entrance_client_config(
            &state,
            "alice",
            &client_private,
            DEFAULT_TUNNEL_DNS,
            DEFAULT_TUNNEL_ALLOWED_IPS,
            DEFAULT_TUNNEL_KEEPALIVE_SECS,
        )
        .unwrap();

        assert!(config.contains("[Interface]"));
        assert!(config.contains(&format!("PrivateKey = {client_private}")));
        // адрес пользователя с маской подсети входа (не /32)
        assert!(config.contains("Address = 10.9.0.2/24"), "{config}");
        assert!(config.contains("DNS = 77.88.8.8"));
        assert!(config.contains("MTU = 1280"));
        // обфускация 3.1 перенесена байт-в-байт
        assert!(config.contains("Jc = 4"));
        assert!(config.contains("Jmin = 10"));
        assert!(config.contains("Jmax = 50"));
        assert!(config.contains("S1 = 64"));
        assert!(config.contains("H1 = 123456789"));
        assert!(config.contains("[Peer]"));
        // публичный ключ сервера выведен из приватного ключа входа
        assert!(config.contains(&format!("PublicKey = {ALICE_PUBLIC}")));
        assert!(config.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(config.contains("Endpoint = vpn.example.org:443"));
        assert!(config.contains("PersistentKeepalive = 25"));
        // секрет входа в клиентский конфиг не попадает
        assert!(!config.contains("entrance-awg-private-key"));
        assert!(!config.contains(ALICE_PRIVATE));
    }

    #[test]
    fn entrance_client_config_rejects_mismatched_key_and_missing_entrance() {
        let mut state = state_with_real_keys();
        let (client_private, _) = generate_awg_keypair().unwrap();
        // ключ клиента не совпадает с публичным ключом в состоянии
        let error = entrance_client_config(
            &state,
            "alice",
            &client_private,
            DEFAULT_TUNNEL_DNS,
            DEFAULT_TUNNEL_ALLOWED_IPS,
            DEFAULT_TUNNEL_KEEPALIVE_SECS,
        )
        .unwrap_err();
        assert_eq!(error, AwgConfigError::InvalidKey);

        // неизвестный пользователь
        state.users[0].awg_public_key = x25519_public(&client_private).unwrap();
        assert_eq!(
            entrance_client_params(&state, "nobody", DEFAULT_TUNNEL_DNS).unwrap_err(),
            AwgConfigError::UserNotFound("nobody".to_string())
        );

        // нет параметров AWG-входа
        let mut no_awg = state.clone();
        no_awg.entrance.awg = None;
        no_awg.users.clear();
        assert_eq!(
            entrance_client_config(
                &no_awg,
                "alice",
                &client_private,
                DEFAULT_TUNNEL_DNS,
                DEFAULT_TUNNEL_ALLOWED_IPS,
                DEFAULT_TUNNEL_KEEPALIVE_SECS,
            )
            .unwrap_err(),
            AwgConfigError::MissingEntranceAwg
        );
    }

    #[test]
    fn entrance_client_params_lists_values_without_secrets() {
        let state = state_with_real_keys();
        let params = entrance_client_params(&state, "alice", DEFAULT_TUNNEL_DNS).unwrap();
        assert!(
            params.contains(&format!("PublicKey) : {ALICE_PUBLIC}")),
            "{params}"
        );
        assert!(params.contains("Endpoint           : vpn.example.org:443"));
        assert!(params.contains("Address (туннель)  : 10.9.0.2/24"));
        assert!(params.contains("MTU                : 1280"));
        assert!(params.contains("Jc = 4"));
        // ни один приватный ключ не выведен
        assert!(!params.contains("PrivateKey"));
        assert!(!params.contains(ALICE_PRIVATE));
        assert!(!params.contains("entrance-awg-private-key"));
        assert!(!params.contains(&state.users[0].awg_public_key));
    }

    #[test]
    fn entrance_setconf_emits_peer_per_user_and_keeps_obfuscation() {
        let config = entrance_setconf(&state_with_users()).unwrap();
        assert_eq!(config.matches("[Peer]").count(), 2);
        assert!(config.contains("PrivateKey = entrance-awg-private-key"));
        assert!(config.contains("ListenPort = 443"));
        assert!(config.contains("Jc = 4"));
        assert!(config.contains("Jmin = 10"));
        assert!(config.contains("S1 = 64"));
        assert!(config.contains("PublicKey = awg-alice"));
        assert!(config.contains("PublicKey = awg-bob"));
        assert!(config.contains("AllowedIPs = 10.9.0.2/32"));
        assert!(config.contains("AllowedIPs = 10.9.0.3/32"));
        assert!(!config.contains("Address ="));
        assert!(!config.contains("DNS ="));
        assert!(!config.contains("MTU ="));
    }

    #[test]
    fn entrance_setconf_skips_disabled_user() {
        // M5: отключённая учётка выпадает из пигов, но остаётся в state.
        let mut state = state_with_users();
        state.users[1].enabled = false;
        let config = entrance_setconf(&state).unwrap();
        assert_eq!(config.matches("[Peer]").count(), 1);
        assert!(config.contains("PublicKey = awg-alice"));
        assert!(!config.contains("PublicKey = awg-bob"));
        assert!(!config.contains("10.9.0.3/32"));
    }

    #[test]
    fn entrance_setconf_requires_awg_entrance() {
        let mut state = state_with_users();
        state.entrance.awg = None;
        assert!(matches!(
            entrance_setconf(&state),
            Err(AwgConfigError::InvalidState(StateError::MissingAwgInbound))
        ));

        state.users.clear();
        assert!(matches!(
            entrance_setconf(&state),
            Err(AwgConfigError::MissingEntranceAwg)
        ));
    }

    #[test]
    fn entrance_setconf_rejects_ipv6_subnet_in_v1() {
        let mut state = state_with_users();
        state.entrance.awg.as_mut().unwrap().subnet = "fd00::/64".parse().unwrap();
        state.users[0].awg_address = "fd00::2".parse().unwrap();
        state.users[1].awg_address = "fd00::3".parse().unwrap();
        assert!(matches!(
            entrance_setconf(&state),
            Err(AwgConfigError::InvalidState(
                StateError::AwgSubnetIpv6Unsupported(_)
            ))
        ));
    }

    #[test]
    fn peer_allowed_ips_ipv6_uses_128_prefix() {
        assert_eq!(peer_allowed_ips("fd00::2".parse().unwrap()), "fd00::2/128");
    }

    #[test]
    fn entrance_setconf_strips_wg_quick_keys_smuggled_in_obfuscation() {
        let mut state = state_with_users();
        let obfuscation = &mut state.entrance.awg.as_mut().unwrap().obfuscation;
        obfuscation.insert("Address".to_string(), "10.0.0.1/24".to_string());
        obfuscation.insert("DNS".to_string(), "1.1.1.1".to_string());
        obfuscation.insert("MTU".to_string(), "1280".to_string());
        obfuscation.insert("PreUp".to_string(), "echo up".to_string());
        let config = entrance_setconf(&state).unwrap();
        for removed in ["Address =", "DNS =", "MTU =", "PreUp ="] {
            assert!(!config.contains(removed), "не удалено: {removed}");
        }
        assert!(config.contains("Jc = 4"));
    }

    #[test]
    fn exit_setconf_strips_address_dns_mtu_and_keeps_obfuscation() {
        let path = parse_awg_conf(AWG_CONF).unwrap();
        let full = exit_config(&path);
        let setconf = exit_setconf(&path);

        assert!(full.contains("Address = 10.8.0.2/32, fd00::2/128"));
        assert!(full.contains("DNS = 1.1.1.1, 8.8.8.8"));
        assert!(full.contains("MTU = 1280"));

        assert!(!setconf.contains("Address ="));
        assert!(!setconf.contains("DNS ="));
        assert!(!setconf.contains("MTU ="));
        assert!(setconf.contains("PrivateKey = example-private-key"));
        assert!(setconf.contains("Jc = 4"));
        assert!(setconf.contains("Jmin = 10"));
        assert!(setconf.contains("S1 = 30"));
        assert!(setconf.contains("I1 = <b 0xdeadbeef>"));
        assert!(setconf.contains("HeaderProtectionKey = example-header-protection-key"));
        assert!(setconf.contains("PublicKey = example-peer-public-key"));
        assert!(setconf.contains("PresharedKey = example-preshared-key"));
        assert!(setconf.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(setconf.contains("Endpoint = exit.example.net:443"));
        assert!(setconf.contains("PersistentKeepalive = 25"));
    }

    #[test]
    fn strip_removes_table_and_hooks_but_keeps_listen_port() {
        let config = "\
[Interface]
PrivateKey = k
ListenPort = 443
Address = 10.9.0.1/24
Table = off
PreUp = echo up
PostDown = echo down
Jc = 4

[Peer]
PublicKey = p
AllowedIPs = 10.9.0.2/32
";
        let stripped = strip_for_setconf(config);
        for removed in ["Address =", "Table =", "PreUp =", "PostDown ="] {
            assert!(!stripped.contains(removed), "не удалено: {removed}");
        }
        assert!(stripped.contains("ListenPort = 443"));
        assert!(stripped.contains("Jc = 4"));
        assert!(stripped.contains("AllowedIPs = 10.9.0.2/32"));
    }

    #[test]
    fn ipv6_endpoint_is_bracketed() {
        assert_eq!(format_endpoint("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(
            format_endpoint("exit.example.net", 443),
            "exit.example.net:443"
        );
    }
}
