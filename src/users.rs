//! Пользователи RU-входа (M5): операции над состоянием, генерация identity и
//! персональные подписки.
//!
//! Модель живёт в `state.json` (см. design D1): пользователь = одно устройство
//! на каждый вход, identity (`reality_uuid`, `awg_public_key` + адрес) не
//! меняются при переименовании. Учёт трафика здесь сознательно нет — видимую
//! часть («кто на входе») даёт панель M9.
//!
//! Операции повторяют приём `add_exit`: клон → мутация → `validate()` →
//! замена. При ошибке состояние остаётся прежним.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use thiserror::Error;

use crate::awg;
use ipnet::IpNet;

use crate::state::{is_sub_token, State, StateError, User, SUB_TOKEN_LEN};

/// Токен подписки не получился (нет источника случайности).
#[derive(Debug, Error)]
pub enum UserError {
    #[error(transparent)]
    State(#[from] StateError),
    #[error("не удалось получить случайные байты для identity")]
    Random,
    #[error(
        "параметры AWG-входа (entrance.awg) не заданы: пользователю нельзя выдать пир и адрес"
    )]
    MissingAwgEntrance,
    #[error("имя пользователя не может быть пустым")]
    EmptyName,
    #[error("AWG-ключ: {0}")]
    AwgKey(String),
}

/// Что задаёт человек при добавлении; остальное генерируется.
#[derive(Debug, Clone, Default)]
pub struct UserDraft {
    /// Отображаемое имя (обязательно, уникально).
    pub name: String,
    /// Reality-UUID; по умолчанию — новый v4.
    pub reality_uuid: Option<String>,
    /// Публичный ключ клиента: режим «ключи на стороне клиента». По умолчанию
    /// сервер генерирует пару и отдаёт приватный ключ наружу (в state он не
    /// сохраняется).
    pub awg_public_key: Option<String>,
    /// Адрес пира; по умолчанию — первый свободный в подсети входа.
    pub awg_address: Option<IpAddr>,
}

/// Результат генерации учётки: пользователь + (если пару делал сервер)
/// приватный ключ клиента для выдачи конфига.
#[derive(Debug, Clone)]
pub struct IssuedUser {
    pub user: User,
    pub awg_client_private_key: Option<String>,
}

impl State {
    /// Добавляет готового пользователя (identity уже сгенерированы).
    pub fn add_user(&mut self, user: User) -> Result<(), StateError> {
        let mut candidate = self.clone();
        candidate.users.push(user);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Удаляет пользователя по имени или id. Подписка отзываётся сама: токена
    /// в состоянии больше нет, `/sub/<token>` отдаёт 404.
    pub fn remove_user(&mut self, name_or_id: &str) -> Result<User, StateError> {
        let mut candidate = self.clone();
        let index = candidate
            .users
            .iter()
            .position(|user| matches_user(user, name_or_id))
            .ok_or_else(|| StateError::UserNotFound(name_or_id.to_string()))?;
        let removed = candidate.users.remove(index);
        candidate.validate()?;
        *self = candidate;
        Ok(removed)
    }

    /// Переименовывает пользователя. Identity (id, UUID, AWG-ключ, адрес) не
    /// меняются — ярлык `user-<id>-reality` в конфиге и счётчики остаются.
    pub fn rename_user(&mut self, name_or_id: &str, new_name: &str) -> Result<User, StateError> {
        let mut candidate = self.clone();
        let index = candidate
            .users
            .iter()
            .position(|user| matches_user(user, name_or_id))
            .ok_or_else(|| StateError::UserNotFound(name_or_id.to_string()))?;
        candidate.users[index].name = new_name.trim().to_string();
        candidate.validate()?;
        let user = candidate.users[index].clone();
        *self = candidate;
        Ok(user)
    }

    /// Включает/отключает учётку: отключённый пользователь выпадает из
    /// клиентов Reality и пиров AWG, но сохраняет identity.
    pub fn set_user_enabled(
        &mut self,
        name_or_id: &str,
        enabled: bool,
    ) -> Result<User, StateError> {
        let mut candidate = self.clone();
        let index = candidate
            .users
            .iter()
            .position(|user| matches_user(user, name_or_id))
            .ok_or_else(|| StateError::UserNotFound(name_or_id.to_string()))?;
        candidate.users[index].enabled = enabled;
        candidate.validate()?;
        let user = candidate.users[index].clone();
        *self = candidate;
        Ok(user)
    }

    /// Возвращает токен подписки, выпуская новый, если его ещё нет.
    pub fn ensure_sub_token(&mut self, name_or_id: &str) -> Result<String, UserError> {
        if let Some(token) = self
            .find_user(name_or_id)
            .map_err(UserError::State)?
            .sub_token
            .clone()
        {
            return Ok(token);
        }
        self.rotate_sub_token(name_or_id)
    }

    /// Выпускает новый токен подписки: старый перестаёт работать.
    pub fn rotate_sub_token(&mut self, name_or_id: &str) -> Result<String, UserError> {
        let mut candidate = self.clone();
        let index = candidate
            .users
            .iter()
            .position(|user| matches_user(user, name_or_id))
            .ok_or_else(|| StateError::UserNotFound(name_or_id.to_string()))?;
        // 16 байт энтропии — коллизии практически невозможны, цикл страхует
        // от состояния, в котором токены уже переиспользованы руками.
        for _ in 0..8 {
            let token = new_sub_token()?;
            if candidate
                .users
                .iter()
                .any(|other| other.sub_token.as_deref() == Some(token.as_str()))
            {
                continue;
            }
            candidate.users[index].sub_token = Some(token.clone());
            candidate.validate()?;
            *self = candidate;
            return Ok(token);
        }
        Err(UserError::Random)
    }

    /// Находит пользователя по имени, а если не нашли — по числовому id.
    pub fn find_user(&self, name_or_id: &str) -> Result<&User, StateError> {
        self.users
            .iter()
            .find(|user| matches_user(user, name_or_id))
            .ok_or_else(|| StateError::UserNotFound(name_or_id.to_string()))
    }
    /// Пользователь по токену подписки (роут `/sub/<token>`).
    pub fn user_by_sub_token(&self, token: &str) -> Option<&User> {
        self.users
            .iter()
            .find(|user| user.sub_token.as_deref() == Some(token))
    }

    /// Следующий свободный id (нумерация с 1: `user-0-...` оставлен за
    /// исторической единственной учёткой, если она появится).
    #[must_use]
    pub fn next_user_id(&self) -> u64 {
        self.users
            .iter()
            .map(|user| user.id)
            .max()
            .map_or(1, |max| max.saturating_add(1))
    }

    /// Первый свободный адрес пира в подсети входа: network+2 и далее
    /// (network+1 — сам интерфейс входа, см. `awg_apply::entrance_address`).
    pub fn free_awg_address(&self) -> Result<IpAddr, UserError> {
        let inbound = self
            .entrance
            .awg
            .as_ref()
            .ok_or(UserError::MissingAwgEntrance)?;
        let subnet = inbound.subnet;
        let used: std::collections::HashSet<IpAddr> =
            self.users.iter().map(|user| user.awg_address).collect();
        // Обходим только IPv4-подсеть: v1 (см. StateError::AwgSubnetIpv6Unsupported).
        let IpNet::V4(v4) = subnet else {
            return Err(UserError::State(StateError::AwgSubnetIpv6Unsupported(
                subnet,
            )));
        };
        let start = u32::from(v4.network()) + 2;
        // Широковещательный адрес пиру не выдаём.
        let last_host = u32::from(v4.broadcast()).saturating_sub(1);
        for value in start..=last_host {
            let addr = IpAddr::from(Ipv4Addr::from(value));
            if !used.contains(&addr) {
                return Ok(addr);
            }
        }
        Err(UserError::State(StateError::AwgSubnetExhausted(subnet)))
    }
}

/// Совпадение пользователя с аргументом CLI: по имени, либо по числовому id.
fn matches_user(user: &User, name_or_id: &str) -> bool {
    let needle = name_or_id.trim();
    if needle.is_empty() {
        return false;
    }
    if user.name == needle {
        return true;
    }
    if let Ok(id) = needle.parse::<u64>() {
        return user.id == id;
    }
    false
}

/// Генерирует недостающие identity и возвращает учётку (+ приватный ключ
/// клиента, если пару сделал сервер).
pub fn issue_user(state: &State, draft: UserDraft) -> Result<IssuedUser, UserError> {
    let name = draft.name.trim().to_string();
    if name.is_empty() {
        return Err(UserError::EmptyName);
    }
    if state.users.iter().any(|user| user.name == name) {
        return Err(UserError::State(StateError::DuplicateUserName(name)));
    }

    let reality_uuid = match draft.reality_uuid {
        Some(raw) => raw.trim().to_string(),
        None => new_uuid()?,
    };
    if reality_uuid.is_empty() {
        return Err(UserError::State(StateError::EmptyUserRealityUuid(
            name.clone(),
        )));
    }

    let mut client_private = None;
    let awg_public_key = match draft.awg_public_key {
        Some(raw) => awg::normalize_key(&raw).map_err(|e| UserError::AwgKey(e.to_string()))?,
        None => {
            let (private, public) =
                awg::generate_awg_keypair().map_err(|e| UserError::AwgKey(e.to_string()))?;
            client_private = Some(private);
            public
        }
    };

    let awg_address = match draft.awg_address {
        Some(address) => address,
        None => state.free_awg_address()?,
    };

    let user = User {
        id: state.next_user_id(),
        name,
        reality_uuid,
        awg_public_key,
        awg_address,
        enabled: true,
        sub_token: None,
    };
    Ok(IssuedUser {
        user,
        awg_client_private_key: client_private,
    })
}

/// UUID v4: `/proc/sys/kernel/random/uuid`, иначе — из `getrandom` (тесты и
/// macOS).
pub fn new_uuid() -> Result<String, UserError> {
    if let Ok(raw) = std::fs::read_to_string("/proc/sys/kernel/random/uuid") {
        let uuid = raw.trim().to_string();
        if uuid.len() == 36 {
            return Ok(uuid);
        }
    }
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| UserError::Random)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80; // variant 10
    let hex = hex_string(&bytes);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    );
    Ok(uuid)
}

/// Новый токен подписки: 32 hex-символа (16 байт энтропии).
pub fn new_sub_token() -> Result<String, UserError> {
    let mut bytes = [0u8; SUB_TOKEN_LEN / 2];
    getrandom::getrandom(&mut bytes).map_err(|_| UserError::Random)?;
    let token = hex_string(&bytes);
    debug_assert!(is_sub_token(&token));
    Ok(token)
}

fn hex_string(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Ссылка Reality-входа для клиента (то же начертание, что выдаёт провижининг
/// выходов: `flow=xtls-rprx-vision`, self-steal SNI = домен входа).
///
/// `pbk` выводится из приватного ключа входа (`x25519_public`); сам приватный
/// ключ в строку не попадает. Порт входа — 443 (см. `render::reality_inbound`).
pub fn reality_link(state: &State, user: &User) -> Result<String, UserError> {
    let public_key = awg::x25519_public(&state.entrance.reality.private_key)
        .map_err(|e| UserError::AwgKey(e.to_string()))?;
    // Xray (`xray x25519`) оперирует pbk без выравнивания, и клиент v26.11.9
    // отвергает ключ с `=`: `Failed to build REALITY config: invalid
    // "password"`. Ссылка отдаётся в том же начертании, что печатает xray.
    let public_key = public_key.trim_end_matches('=').to_string();
    let short_id = state
        .entrance
        .reality
        .short_ids
        .iter()
        .find(|sid| !sid.trim().is_empty())
        .cloned()
        .unwrap_or_default();
    let sid_part = if short_id.is_empty() {
        String::new()
    } else {
        format!("&sid={short_id}")
    };
    Ok(format!(
        "vless://{}@{}:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni={}&fp=chrome&pbk={}{}&type=tcp#{}",
        user.reality_uuid,
        state.entrance.domain,
        state.entrance.domain,
        public_key,
        sid_part,
        encode_fragment(&user.name),
    ))
}

/// Текст персональной подписки: ссылка Reality + параметры AWG-входа.
///
/// Приватных ключей нет: для AWG здесь режим «ключи на стороне клиента»
/// (готовый конфиг с ключами на сервере выдаёт `vpn-chain awg client`).
pub fn subscription_text(state: &State, user: &User) -> Result<String, UserError> {
    let link = reality_link(state, user)?;
    let mut out = String::new();
    out.push_str(&format!("# vpn-chain: подписка `{}`\n", user.name));
    out.push_str(&format!("{link}\n"));
    // Блок AWG — по возможности: битый ключ входа или невалидное состояние
    // не должны лишать пользователя ссылки Reality (она уже в тексте).
    if state.entrance.awg.is_some() {
        match awg::entrance_client_params(state, &user.name, default_dns(state)) {
            Ok(params) => {
                out.push_str("\n# AmneziaWG 3.1 — параметры входа (ключи генерирует клиент):\n");
                for line in params.lines() {
                    out.push_str(&format!("# {line}\n"));
                }
                out.push_str(
                    "# готовый конфиг с ключами на сервере: vpn-chain awg client <имя> (меняет AWG-identity)\n",
                );
            }
            Err(error) => {
                out.push_str(&format!(
                    "\n# AmneziaWG: параметры входа не выданы ({error}); ключи входа проверьте в entrance.awg\n"
                ));
            }
        }
    }
    Ok(out)
}

/// DNS туннеля для подписки: тот же дефолт, что у `awg client`.
fn default_dns(_state: &State) -> IpAddr {
    IpAddr::from_str("77.88.8.8").expect("константа корректна")
}

/// Кодирует якорь ссылки (имя пользователя может содержать пробелы/кириллицу).
fn encode_fragment(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Entrance, Panel, Probes, RealityInbound, User};
    use std::net::Ipv4Addr;

    /// Состояние с реальными base64-ключами (для `x25519_public` в ссылках).
    fn base_state() -> State {
        let (reality_private, _) = awg::generate_awg_keypair().expect("ключи reality");
        let (awg_private, _) = awg::generate_awg_keypair().expect("ключи awg");
        State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: reality_private,
                    short_ids: vec!["ab12".to_string()],
                    dest: "127.0.0.1:8443".to_string(),
                },
                awg: Some(crate::state::AwgInbound {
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
                "AAAA",
                IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2)),
            )],
            exits: vec![],
            pins: vec![],
            custom_direct: vec![],
            custom_blocked: vec![],
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 5,
                timeout: "10s".to_string(),
            },
            default_route: crate::state::DefaultRoute::Direct,
            panel: Panel::default(),
        }
    }

    #[test]
    fn issue_user_generates_identity_and_next_address() {
        let state = base_state();
        let issued = issue_user(
            &state,
            UserDraft {
                name: "bob".to_string(),
                ..Default::default()
            },
        )
        .expect("выпуск учётки");
        assert_eq!(issued.user.id, 2);
        // network+1 занят входом, network+2 — alice; следующий — .3
        assert_eq!(
            issued.user.awg_address,
            "10.9.0.3".parse::<IpAddr>().unwrap()
        );
        assert_eq!(new_uuid().expect("uuid").len(), 36);
        assert!(is_sub_token(&new_sub_token().expect("токен")));
        // Приватный ключ клиента наружу есть, в состоянии его нет.
        assert!(issued.awg_client_private_key.is_some());
        assert!(!format!("{:?}", issued.user).contains("Private"));
    }

    #[test]
    fn issue_user_accepts_client_side_key_and_explicit_address() {
        let state = base_state();
        let (private, public) = awg::generate_awg_keypair().expect("пара клиента");
        let issued = issue_user(
            &state,
            UserDraft {
                name: "carol".to_string(),
                awg_public_key: Some(public.clone()),
                awg_address: Some("10.9.0.50".parse().unwrap()),
                reality_uuid: Some("22222222-2222-2222-2222-222222222222".to_string()),
            },
        )
        .expect("выпуск учётки");
        assert_eq!(issued.user.awg_public_key, public);
        assert_eq!(issued.awg_client_private_key, None);
        assert_eq!(
            issued.user.awg_address,
            "10.9.0.50".parse::<IpAddr>().unwrap()
        );
        let _ = private;
    }

    #[test]
    fn issue_user_rejects_duplicate_name_and_empty_name() {
        let state = base_state();
        let error = issue_user(
            &state,
            UserDraft {
                name: "alice".to_string(),
                ..Default::default()
            },
        )
        .expect_err("имя занято");
        assert!(matches!(
            error,
            UserError::State(StateError::DuplicateUserName(_))
        ));
        assert!(matches!(
            issue_user(&state, UserDraft::default()),
            Err(UserError::EmptyName)
        ));
    }

    #[test]
    fn free_awg_address_reports_exhaustion() {
        // /29: network .0, вход .1, alice .2, broadcast .7 — пирам доступны
        // .3…\.6; после их заполнения адресов не остаётся.
        let mut state = base_state();
        state.entrance.awg.as_mut().expect("awg").subnet = "10.9.0.0/29".parse().unwrap();
        assert_eq!(
            state.free_awg_address().expect("свободный"),
            "10.9.0.3".parse::<IpAddr>().unwrap()
        );
        for (index, last) in ["10.9.0.3", "10.9.0.4", "10.9.0.5", "10.9.0.6"]
            .into_iter()
            .enumerate()
        {
            state.users.push(User::new(
                2 + index as u64,
                format!("peer{index}"),
                format!("22222222-2222-2222-2222-22222222222{index}"),
                format!("BBBB{index}"),
                last.parse().unwrap(),
            ));
        }
        assert!(matches!(
            state.free_awg_address(),
            Err(UserError::State(StateError::AwgSubnetExhausted(_)))
        ));
    }

    #[test]
    fn user_ops_are_atomic_and_lookup_by_id_or_name() {
        let mut state = base_state();
        let issued = issue_user(
            &state,
            UserDraft {
                name: "bob".to_string(),
                ..Default::default()
            },
        )
        .expect("выпуск");
        state.add_user(issued.user).expect("добавление");
        assert_eq!(state.find_user("2").expect("по id").name, "bob");
        assert_eq!(state.find_user("bob").expect("по имени").id, 2);

        // Переименование не трогает identity.
        let renamed = state.rename_user("bob", "bobby").expect("rename");
        assert_eq!(renamed.id, 2);
        assert_eq!(renamed.awg_address, "10.9.0.3".parse::<IpAddr>().unwrap());
        assert_eq!(renamed.reality_uuid, state.users[1].reality_uuid);

        // Дубликат имени отклоняется, состояние не меняется.
        let before = state.clone();
        assert!(matches!(
            state.rename_user("bobby", "alice"),
            Err(StateError::DuplicateUserName(_))
        ));
        assert_eq!(state, before);

        let removed = state.remove_user("2").expect("удаление по id");
        assert_eq!(removed.name, "bobby");
        assert!(matches!(
            state.remove_user("нет-такого"),
            Err(StateError::UserNotFound(_))
        ));
    }

    #[test]
    fn enable_disable_keeps_identity_and_changes_only_flag() {
        let mut state = base_state();
        let before = state.users[0].clone();
        let disabled = state.set_user_enabled("alice", false).expect("отключение");
        assert!(!disabled.enabled);
        assert_eq!(disabled.reality_uuid, before.reality_uuid);
        assert_eq!(disabled.awg_public_key, before.awg_public_key);
        assert_eq!(disabled.awg_address, before.awg_address);
        let enabled = state.set_user_enabled("alice", true).expect("включение");
        assert_eq!(enabled, before);
    }

    #[test]
    fn sub_token_is_lazy_stable_and_rotatable() {
        let mut state = base_state();
        let token = state.ensure_sub_token("alice").expect("выпуск токена");
        assert!(is_sub_token(&token));
        assert_eq!(state.ensure_sub_token("alice").expect("тот же"), token);
        let rotated = state.rotate_sub_token("alice").expect("ротация");
        assert_ne!(rotated, token);
        assert_eq!(
            state.find_user("alice").expect("юзер").sub_token.as_deref(),
            Some(rotated.as_str())
        );
        assert!(state.user_by_sub_token(&token).is_none());
        assert!(state.user_by_sub_token(&rotated).is_some());
    }

    #[test]
    fn invalid_sub_token_rejected_by_validate() {
        let mut state = base_state();
        state.users[0].sub_token = Some("короткий".to_string());
        assert!(matches!(
            state.validate(),
            Err(StateError::InvalidUserSubToken(_))
        ));
        let token = new_sub_token().expect("токен");
        state.users[0].sub_token = Some(token.clone());
        let mut second = state.users[0].clone();
        second.id = 2;
        second.name = "bob".to_string();
        second.reality_uuid = "22222222-2222-2222-2222-222222222222".to_string();
        second.awg_public_key = "BBBB".to_string();
        second.awg_address = "10.9.0.3".parse().unwrap();
        second.sub_token = Some(token);
        state.users.push(second);
        assert!(matches!(
            state.validate(),
            Err(StateError::DuplicateUserSubToken(_))
        ));
    }

    #[test]
    fn state_without_new_fields_loads_with_defaults() {
        // Миграция (5.1): state до M5 читается, ключи не меняются.
        let mut state = base_state();
        state.users[0].sub_token = Some(new_sub_token().expect("токен"));
        let mut value: serde_json::Value =
            serde_json::from_str(&state.to_json().expect("сериализация")).expect("json");
        // Формат state до M5: полей `enabled` и токена нет вовсе.
        let user = value["users"][0].as_object_mut().expect("user");
        user.remove("enabled");
        user.remove("sub_token");
        let loaded = State::from_json(&value.to_string()).expect("чтение старого state");
        assert!(loaded.users[0].enabled);
        assert_eq!(loaded.users[0].sub_token, None);
        assert_eq!(
            loaded.users[0].reality_uuid,
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(loaded.users[0].awg_public_key, "AAAA");
        loaded.validate().expect("валидность после миграции");
    }

    #[test]
    fn reality_link_parses_back_and_has_no_private_key() {
        let state = base_state();
        let user = &state.users[0];
        let link = reality_link(&state, user).expect("ссылка");
        let parsed = crate::parsers::parse_vless(&link).expect("round-trip ссылки");
        assert!(link.contains("flow=xtls-rprx-vision"));
        assert!(link.contains("sni=vpn.example.org"));
        assert!(link.contains("sid=ab12"));
        assert!(link.ends_with("#alice"));
        // pbk без выравнивания: xray v26.11.9 иначе не собирает REALITY-конфиг
        let pbk = link
            .split("pbk=")
            .nth(1)
            .expect("pbk в ссылке")
            .split('&')
            .next()
            .expect("значение pbk");
        assert_eq!(pbk.len(), 43, "pbk без `=`: {pbk}");
        assert!(!link.contains(&state.entrance.reality.private_key));
        let _ = parsed;
    }

    #[test]
    fn subscription_text_contains_link_and_awg_params_without_secrets() {
        let state = base_state();
        let user = &state.users[0];
        let text = subscription_text(&state, user).expect("подписка");
        assert!(text.contains("vless://"));
        assert!(text.contains("PublicKey"));
        assert!(!text.contains(&state.entrance.reality.private_key));
        assert!(!text.contains(&state.entrance.awg.as_ref().expect("awg").private_key));
    }

    #[test]
    fn subscription_degrades_when_awg_keys_are_broken() {
        // Битый ключ AWG-входа не должен ломать выдачу ссылки Reality.
        let mut state = base_state();
        state.users[0].sub_token = Some(new_sub_token().expect("токен"));
        state.entrance.awg.as_mut().expect("awg").private_key = "не-ключ".to_string();
        let text = subscription_text(&state, &state.users[0]).expect("подписка");
        assert!(text.contains("vless://11111111-1111-1111-1111-111111111111"));
        assert!(text.contains("параметры входа не выданы"));
    }

    #[test]
    fn subscription_name_with_spaces_is_percent_encoded() {
        let mut state = base_state();
        state.users[0].name = "Иван Петров".to_string();
        let link = reality_link(&state, &state.users[0]).expect("ссылка");
        assert!(link.contains("#%D0%98%D0%B2%D0%B0%D0%BD"));
        assert!(!link.contains(' '));
    }
}
