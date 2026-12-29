//! Генерация конфигов AmneziaWG 3.1 для серверного входа и клиентских выходов.
//!
//! Функции чистые: на входе [`State`]/[`AwgPath`], на выходе текст конфига.
//! Параметры обфускации переносятся из состояния без изменений. Address, DNS,
//! MTU и служебные директивы wg-quick отделяются от `awg setconf` — их
//! применяет окружение (`ip addr`, `ip link`), а не setconf (семантика
//! `awg-quick strip`).

use std::fmt::Write;
use std::net::IpAddr;

use thiserror::Error;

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
#[derive(Debug, Error)]
pub enum AwgConfigError {
    #[error("невалидное состояние: {0}")]
    InvalidState(#[from] StateError),
    #[error("в состоянии нет параметров AWG-входа")]
    MissingEntranceAwg,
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
