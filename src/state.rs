//! Модель состояния vpn-chain — единый источник правды для рендеринга.
//!
//! Состояние сериализуется в `state.json` и содержит вход, пользователей,
//! выходы с путями, строгие пины, кастомные правила, параметры проб и
//! маршрут по умолчанию.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Полное состояние цепочки.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub entrance: Entrance,
    pub users: Vec<User>,
    pub exits: Vec<Exit>,
    pub pins: Vec<Pin>,
    #[serde(default)]
    pub custom_direct: Vec<String>,
    #[serde(default)]
    pub custom_blocked: Vec<String>,
    pub probes: Probes,
    pub default_route: DefaultRoute,
}

/// Вход на русском VPS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entrance {
    /// Домен входа; он же serverName Reality self-steal.
    pub domain: String,
    pub reality: RealityInbound,
    /// IP RU-егресса. В v1 не задан — используется адрес входа.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ru_egress_ip: Option<IpAddr>,
}

/// Параметры Reality-инбаунда (self-steal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityInbound {
    /// Приватный ключ Reality сервера.
    pub private_key: String,
    /// Допустимые shortId клиентов.
    pub short_ids: Vec<String>,
    /// Локальный сайт-прикрытие, например `127.0.0.1:8443`.
    pub dest: String,
}

/// Пользователь с отдельной identity на каждый вход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// Стабильный идентификатор; не меняется при переименовании.
    pub id: u64,
    /// Отображаемое имя.
    pub name: String,
    /// Identity на Reality-входе.
    pub reality_uuid: String,
    /// Identity на AWG-входе (публичный ключ пира).
    pub awg_public_key: String,
}

/// Зарубежный выход с независимыми путями.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    pub name: String,
    /// Уникальный fwmark для маршрутизации AWG-пути. Нумерация выходов — с
    /// 0x100; марки 1-2 зарезервированы под tproxy (совпадение с маркой tproxy
    /// даёт петлю маршрутизации).
    pub fwmark: u32,
    /// Принудительный протокол или автоматический перебор.
    pub force: ForceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp: Option<XhttpPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgPath>,
}

/// Режим выбора протокола выхода.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForceMode {
    Auto,
    Reality,
    Xhttp,
    Awg,
}

/// Путь VLESS+Reality.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealityPath {
    pub address: String,
    pub port: u16,
    pub uuid: String,
    pub server_name: String,
    pub public_key: String,
    #[serde(default)]
    pub short_id: String,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<String>,
}

/// Путь VLESS+XHTTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XhttpPath {
    pub address: String,
    pub port: u16,
    pub uuid: String,
    pub server_name: String,
    pub path: String,
    pub mode: String,
    pub host: String,
    #[serde(default)]
    pub fingerprint: String,
}

/// Путь AmneziaWG 3.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwgPath {
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub private_key: String,
    pub peer_public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    /// Address из конфига; в setconf не передаётся.
    pub address: Vec<IpNet>,
    /// DNS из конфига; в setconf не передаётся.
    #[serde(default)]
    pub dns: Vec<String>,
    /// MTU из конфига; в setconf не передаётся.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub allowed_ips: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
    /// Параметры обфускации 3.1 байт-в-байт, например Jc/Jmin/S1/H1.
    #[serde(default)]
    pub obfuscation: BTreeMap<String, String>,
}

/// Строгий пин домена на конкретный выход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Домен или суффикс домена.
    pub domain: String,
    /// Имя закреплённого выхода.
    pub exit: String,
}

/// Параметры проб наблюдателя.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probes {
    /// Интервал между сериями проб, например `30s`.
    pub interval: String,
    /// Число проб в серии.
    pub sampling: u32,
    /// Таймаут одной пробы, например `10s`.
    pub timeout: String,
}

/// Маршрут по умолчанию для трафика без совпавших правил.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultRoute {
    /// Через глобальный balancer путей всех выходов.
    Balancer,
    /// Напрямую.
    Direct,
}

/// Ошибки валидации состояния и операций над ним.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StateError {
    #[error("домен входа не может быть пустым")]
    EmptyEntranceDomain,
    #[error("Reality private key входа не может быть пустым")]
    EmptyRealityPrivateKey,
    #[error("dest Reality-входа не может быть пустым")]
    EmptyRealityDest,
    #[error("Reality-вход должен содержать хотя бы один shortId")]
    EmptyRealityShortIds,

    #[error("имя пользователя не может быть пустым")]
    EmptyUserName,
    #[error("пользователь с именем `{0}` уже существует")]
    DuplicateUserName(String),
    #[error("пользователь с id {0} уже существует")]
    DuplicateUserId(u64),
    #[error("у пользователя `{0}` не задан Reality-uuid")]
    EmptyUserRealityUuid(String),
    #[error("Reality-uuid `{0}` уже используется")]
    DuplicateUserRealityUuid(String),
    #[error("у пользователя `{0}` не задан AWG public key")]
    EmptyUserAwgPublicKey(String),
    #[error("AWG public key `{0}` уже используется")]
    DuplicateUserAwgPublicKey(String),

    #[error("имя выхода не может быть пустым")]
    EmptyExitName,
    #[error("выход с именем `{0}` уже существует")]
    DuplicateExitName(String),
    #[error("fwmark выхода `{0}` не может быть 0")]
    ZeroFwmark(String),
    #[error("fwmark {0} зарезервирован: марки 1-2 заняты tproxy")]
    ReservedFwmark(u32),
    #[error("fwmark {0} уже занят другим выходом")]
    DuplicateFwmark(u32),
    #[error("выход `{0}` не содержит ни одного пути")]
    ExitWithoutPaths(String),
    #[error("выход `{name}` в режиме force={mode:?} не содержит путь {mode:?}")]
    ForcedPathMissing { name: String, mode: ForceMode },
    #[error("выход `{0}` не найден")]
    ExitNotFound(String),
    #[error("выход `{exit}` закреплён пином `{domain}` и не может быть удалён")]
    ExitPinned { exit: String, domain: String },
    #[error("выход `{exit}`: некорректный путь `{path}`: {reason}")]
    InvalidPath {
        exit: String,
        path: &'static str,
        reason: String,
    },

    #[error("домен пина не может быть пустым")]
    EmptyPinDomain,
    #[error("пин для домена `{0}` уже существует")]
    DuplicatePin(String),
    #[error("пин для домена `{0}` не найден")]
    PinNotFound(String),
    #[error("пин ссылается на несуществующий выход `{0}`")]
    PinTargetMissing(String),

    #[error("параметр проб `interval` не задан")]
    EmptyProbeInterval,
    #[error("параметр проб `timeout` не задан")]
    EmptyProbeTimeout,
    #[error("параметр проб `sampling` должен быть больше 0")]
    ZeroProbeSampling,
    #[error("кастомное правило `{field}` содержит пустую строку")]
    EmptyCustomRule { field: &'static str },
}

impl State {
    /// Читает состояние из JSON (`state.json`).
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(json)
    }

    /// Сериализует состояние в JSON (`state.json`).
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Проверяет инварианты состояния до рендеринга или применения.
    pub fn validate(&self) -> Result<(), StateError> {
        if self.entrance.domain.trim().is_empty() {
            return Err(StateError::EmptyEntranceDomain);
        }
        if self.entrance.reality.private_key.trim().is_empty() {
            return Err(StateError::EmptyRealityPrivateKey);
        }
        if self.entrance.reality.dest.trim().is_empty() {
            return Err(StateError::EmptyRealityDest);
        }
        // Xray отвергает Reality-инбаунд с пустым shortIds; пустая строка —
        // допустимый shortId по умолчанию (клиент без sid).
        if self.entrance.reality.short_ids.is_empty() {
            return Err(StateError::EmptyRealityShortIds);
        }

        let mut user_names = HashSet::new();
        let mut user_ids = HashSet::new();
        let mut reality_uuids = HashSet::new();
        let mut awg_keys = HashSet::new();
        for user in &self.users {
            if user.name.trim().is_empty() {
                return Err(StateError::EmptyUserName);
            }
            if !user_ids.insert(user.id) {
                return Err(StateError::DuplicateUserId(user.id));
            }
            if !user_names.insert(user.name.as_str()) {
                return Err(StateError::DuplicateUserName(user.name.clone()));
            }
            if user.reality_uuid.trim().is_empty() {
                return Err(StateError::EmptyUserRealityUuid(user.name.clone()));
            }
            if !reality_uuids.insert(user.reality_uuid.as_str()) {
                return Err(StateError::DuplicateUserRealityUuid(
                    user.reality_uuid.clone(),
                ));
            }
            if user.awg_public_key.trim().is_empty() {
                return Err(StateError::EmptyUserAwgPublicKey(user.name.clone()));
            }
            if !awg_keys.insert(user.awg_public_key.as_str()) {
                return Err(StateError::DuplicateUserAwgPublicKey(
                    user.awg_public_key.clone(),
                ));
            }
        }

        let mut exit_names = HashSet::new();
        let mut fwmarks = HashSet::new();
        for exit in &self.exits {
            exit.validate()?;
            if !exit_names.insert(exit.name.as_str()) {
                return Err(StateError::DuplicateExitName(exit.name.clone()));
            }
            if !fwmarks.insert(exit.fwmark) {
                return Err(StateError::DuplicateFwmark(exit.fwmark));
            }
        }

        let mut pin_domains = HashSet::new();
        for pin in &self.pins {
            if pin.domain.trim().is_empty() {
                return Err(StateError::EmptyPinDomain);
            }
            if !pin_domains.insert(pin.domain.as_str()) {
                return Err(StateError::DuplicatePin(pin.domain.clone()));
            }
            if !exit_names.contains(pin.exit.as_str()) {
                return Err(StateError::PinTargetMissing(pin.exit.clone()));
            }
        }

        if self.probes.interval.trim().is_empty() {
            return Err(StateError::EmptyProbeInterval);
        }
        if self.probes.timeout.trim().is_empty() {
            return Err(StateError::EmptyProbeTimeout);
        }
        if self.probes.sampling == 0 {
            return Err(StateError::ZeroProbeSampling);
        }

        // Пустая строка в кастомных правилах попала бы в xray-конфиг как
        // невалидный домен и уронила бы приём конфига.
        if self.custom_direct.iter().any(|rule| rule.trim().is_empty()) {
            return Err(StateError::EmptyCustomRule {
                field: "custom_direct",
            });
        }
        if self
            .custom_blocked
            .iter()
            .any(|rule| rule.trim().is_empty())
        {
            return Err(StateError::EmptyCustomRule {
                field: "custom_blocked",
            });
        }

        Ok(())
    }

    /// Добавляет выход. При ошибке состояние не меняется.
    pub fn add_exit(&mut self, exit: Exit) -> Result<(), StateError> {
        let mut candidate = self.clone();
        candidate.exits.push(exit);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Удаляет выход. Выход, закреплённый пином, удалить нельзя.
    pub fn remove_exit(&mut self, name: &str) -> Result<Exit, StateError> {
        let mut candidate = self.clone();
        let index = candidate
            .exits
            .iter()
            .position(|exit| exit.name == name)
            .ok_or_else(|| StateError::ExitNotFound(name.to_string()))?;
        if let Some(pin) = candidate.pins.iter().find(|pin| pin.exit == name) {
            return Err(StateError::ExitPinned {
                exit: name.to_string(),
                domain: pin.domain.clone(),
            });
        }
        let removed = candidate.exits.remove(index);
        candidate.validate()?;
        *self = candidate;
        Ok(removed)
    }

    /// Добавляет строгий пин. При ошибке состояние не меняется.
    pub fn add_pin(&mut self, pin: Pin) -> Result<(), StateError> {
        let mut candidate = self.clone();
        candidate.pins.push(pin);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Удаляет пин домена. При ошибке состояние не меняется.
    pub fn remove_pin(&mut self, domain: &str) -> Result<Pin, StateError> {
        let mut candidate = self.clone();
        let index = candidate
            .pins
            .iter()
            .position(|pin| pin.domain == domain)
            .ok_or_else(|| StateError::PinNotFound(domain.to_string()))?;
        let removed = candidate.pins.remove(index);
        candidate.validate()?;
        *self = candidate;
        Ok(removed)
    }
}

impl Exit {
    fn validate(&self) -> Result<(), StateError> {
        if self.name.trim().is_empty() {
            return Err(StateError::EmptyExitName);
        }
        if self.fwmark == 0 {
            return Err(StateError::ZeroFwmark(self.name.clone()));
        }
        // Марка tproxy (1) и соседняя служебная (2) не должны совпадать с
        // fwmark выхода: ip rule fwmark -> local route иначе даёт петлю.
        if (1..=2).contains(&self.fwmark) {
            return Err(StateError::ReservedFwmark(self.fwmark));
        }
        if self.reality.is_none() && self.xhttp.is_none() && self.awg.is_none() {
            return Err(StateError::ExitWithoutPaths(self.name.clone()));
        }

        let forced_path_exists = match self.force {
            ForceMode::Auto => true,
            ForceMode::Reality => self.reality.is_some(),
            ForceMode::Xhttp => self.xhttp.is_some(),
            ForceMode::Awg => self.awg.is_some(),
        };
        if !forced_path_exists {
            return Err(StateError::ForcedPathMissing {
                name: self.name.clone(),
                mode: self.force,
            });
        }

        if let Some(path) = &self.reality {
            path.validate(&self.name)?;
        }
        if let Some(path) = &self.xhttp {
            path.validate(&self.name)?;
        }
        if let Some(path) = &self.awg {
            path.validate(&self.name)?;
        }

        Ok(())
    }
}

impl RealityPath {
    fn validate(&self, exit: &str) -> Result<(), StateError> {
        validate_path_field(exit, "reality", "address", &self.address)?;
        validate_path_port(exit, "reality", self.port)?;
        validate_path_field(exit, "reality", "uuid", &self.uuid)?;
        validate_path_field(exit, "reality", "server_name", &self.server_name)?;
        validate_path_field(exit, "reality", "public_key", &self.public_key)?;
        Ok(())
    }
}

impl XhttpPath {
    fn validate(&self, exit: &str) -> Result<(), StateError> {
        validate_path_field(exit, "xhttp", "address", &self.address)?;
        validate_path_port(exit, "xhttp", self.port)?;
        validate_path_field(exit, "xhttp", "uuid", &self.uuid)?;
        validate_path_field(exit, "xhttp", "server_name", &self.server_name)?;
        validate_path_field(exit, "xhttp", "path", &self.path)?;
        validate_path_field(exit, "xhttp", "mode", &self.mode)?;
        validate_path_field(exit, "xhttp", "host", &self.host)?;
        Ok(())
    }
}

impl AwgPath {
    fn validate(&self, exit: &str) -> Result<(), StateError> {
        validate_path_field(exit, "awg", "endpoint_host", &self.endpoint_host)?;
        validate_path_port(exit, "awg", self.endpoint_port)?;
        validate_path_field(exit, "awg", "private_key", &self.private_key)?;
        validate_path_field(exit, "awg", "peer_public_key", &self.peer_public_key)?;
        if self.address.is_empty() {
            return Err(StateError::InvalidPath {
                exit: exit.to_string(),
                path: "awg",
                reason: "поле `address` не задано".to_string(),
            });
        }
        Ok(())
    }
}

fn validate_path_field(
    exit: &str,
    path: &'static str,
    field: &str,
    value: &str,
) -> Result<(), StateError> {
    if value.trim().is_empty() {
        return Err(StateError::InvalidPath {
            exit: exit.to_string(),
            path,
            reason: format!("поле `{field}` не задано"),
        });
    }
    Ok(())
}

fn validate_path_port(exit: &str, path: &'static str, port: u16) -> Result<(), StateError> {
    if port == 0 {
        return Err(StateError::InvalidPath {
            exit: exit.to_string(),
            path,
            reason: "порт не задан".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reality_path() -> RealityPath {
        RealityPath {
            address: "exit.example.net".to_string(),
            port: 443,
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            server_name: "www.example.com".to_string(),
            public_key: "reality-public-key".to_string(),
            short_id: "ab12".to_string(),
            fingerprint: "chrome".to_string(),
            flow: Some("xtls-rprx-vision".to_string()),
        }
    }

    fn xhttp_path() -> XhttpPath {
        XhttpPath {
            address: "exit.example.net".to_string(),
            port: 8443,
            uuid: "22222222-2222-2222-2222-222222222222".to_string(),
            server_name: "cdn.example.com".to_string(),
            path: "/xhttp".to_string(),
            mode: "auto".to_string(),
            host: "cdn.example.com".to_string(),
            fingerprint: "chrome".to_string(),
        }
    }

    fn awg_path() -> AwgPath {
        AwgPath {
            endpoint_host: "exit.example.net".to_string(),
            endpoint_port: 443,
            private_key: "awg-private-key".to_string(),
            peer_public_key: "awg-public-key".to_string(),
            preshared_key: None,
            address: vec!["10.8.0.2/32".parse().unwrap()],
            dns: vec!["1.1.1.1".to_string()],
            mtu: Some(1280),
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
            keepalive: Some(25),
            obfuscation: BTreeMap::from([
                ("Jc".to_string(), "4".to_string()),
                ("Jmin".to_string(), "10".to_string()),
                ("S1".to_string(), "64".to_string()),
            ]),
        }
    }

    fn sample_exit(name: &str, fwmark: u32) -> Exit {
        Exit {
            name: name.to_string(),
            fwmark,
            force: ForceMode::Auto,
            reality: Some(reality_path()),
            xhttp: Some(xhttp_path()),
            awg: Some(awg_path()),
        }
    }

    fn sample_state() -> State {
        State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: "entrance-private-key".to_string(),
                    short_ids: vec!["ab12".to_string()],
                    dest: "127.0.0.1:8443".to_string(),
                },
                ru_egress_ip: None,
            },
            users: vec![User {
                id: 1,
                name: "alice".to_string(),
                reality_uuid: "uuid-alice".to_string(),
                awg_public_key: "awg-alice".to_string(),
            }],
            exits: vec![sample_exit("se", 101)],
            pins: vec![Pin {
                domain: "example.com".to_string(),
                exit: "se".to_string(),
            }],
            custom_direct: vec!["intranet.local".to_string()],
            custom_blocked: vec!["blocked.example".to_string()],
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 5,
                timeout: "10s".to_string(),
            },
            default_route: DefaultRoute::Balancer,
        }
    }

    #[test]
    fn state_serde_round_trip() {
        let state = sample_state();
        let json = state.to_json().unwrap();
        let decoded = State::from_json(&json).unwrap();
        assert_eq!(state, decoded);
    }

    #[test]
    fn state_serde_round_trip_with_ru_egress_ip() {
        let mut state = sample_state();
        state.entrance.ru_egress_ip = Some("192.0.2.10".parse().unwrap());
        let json = state.to_json().unwrap();
        let decoded = State::from_json(&json).unwrap();
        assert_eq!(state, decoded);
    }

    #[test]
    fn valid_sample_state_passes_validation() {
        sample_state().validate().unwrap();
    }

    #[test]
    fn duplicate_exit_name_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(sample_exit("se", 202)).unwrap_err();
        assert_eq!(error, StateError::DuplicateExitName("se".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn duplicate_fwmark_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(sample_exit("nl", 101)).unwrap_err();
        assert_eq!(error, StateError::DuplicateFwmark(101));
        assert_eq!(state, before);
    }

    #[test]
    fn zero_fwmark_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(sample_exit("nl", 0)).unwrap_err();
        assert_eq!(error, StateError::ZeroFwmark("nl".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn reserved_tproxy_fwmark_rejected_without_mutation() {
        for mark in [1, 2] {
            let mut state = sample_state();
            let before = state.clone();
            let error = state.add_exit(sample_exit("nl", mark)).unwrap_err();
            assert_eq!(error, StateError::ReservedFwmark(mark));
            assert_eq!(state, before);
        }
    }

    #[test]
    fn pin_to_missing_exit_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state
            .add_pin(Pin {
                domain: "missing.example".to_string(),
                exit: "missing".to_string(),
            })
            .unwrap_err();
        assert_eq!(error, StateError::PinTargetMissing("missing".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn duplicate_pin_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state
            .add_pin(Pin {
                domain: "example.com".to_string(),
                exit: "se".to_string(),
            })
            .unwrap_err();
        assert_eq!(error, StateError::DuplicatePin("example.com".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn removing_pinned_exit_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.remove_exit("se").unwrap_err();
        assert_eq!(
            error,
            StateError::ExitPinned {
                exit: "se".to_string(),
                domain: "example.com".to_string(),
            }
        );
        assert_eq!(state, before);
    }

    #[test]
    fn removing_missing_exit_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.remove_exit("nl").unwrap_err();
        assert_eq!(error, StateError::ExitNotFound("nl".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn add_and_remove_exit() {
        let mut state = sample_state();
        state.add_exit(sample_exit("nl", 102)).unwrap();
        assert_eq!(state.exits.len(), 2);
        let removed = state.remove_exit("nl").unwrap();
        assert_eq!(removed.name, "nl");
        assert_eq!(state.exits.len(), 1);
    }

    #[test]
    fn add_and_remove_pin() {
        let mut state = sample_state();
        state.add_exit(sample_exit("nl", 102)).unwrap();
        state
            .add_pin(Pin {
                domain: "blocked.example".to_string(),
                exit: "nl".to_string(),
            })
            .unwrap();
        assert_eq!(state.pins.len(), 2);
        let removed = state.remove_pin("blocked.example").unwrap();
        assert_eq!(removed.exit, "nl");
        assert_eq!(state.pins.len(), 1);
    }

    #[test]
    fn force_mode_requires_matching_path() {
        let mut exit = sample_exit("nl", 102);
        exit.reality = None;
        exit.force = ForceMode::Reality;
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(exit).unwrap_err();
        assert_eq!(
            error,
            StateError::ForcedPathMissing {
                name: "nl".to_string(),
                mode: ForceMode::Reality,
            }
        );
        assert_eq!(state, before);
    }

    #[test]
    fn exit_without_paths_rejected() {
        let mut exit = sample_exit("nl", 102);
        exit.reality = None;
        exit.xhttp = None;
        exit.awg = None;
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(exit).unwrap_err();
        assert_eq!(error, StateError::ExitWithoutPaths("nl".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn invalid_path_parameters_rejected() {
        let mut exit = sample_exit("nl", 102);
        exit.reality.as_mut().unwrap().uuid.clear();
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(exit).unwrap_err();
        assert!(matches!(
            error,
            StateError::InvalidPath {
                path: "reality",
                ..
            }
        ));
        assert_eq!(state, before);
    }

    #[test]
    fn duplicate_user_rejected() {
        let mut state = sample_state();
        state.users.push(User {
            id: 2,
            name: "alice".to_string(),
            reality_uuid: "uuid-bob".to_string(),
            awg_public_key: "awg-bob".to_string(),
        });
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::DuplicateUserName("alice".to_string())
        );
    }

    #[test]
    fn duplicate_user_identity_rejected() {
        let mut state = sample_state();
        state.users.push(User {
            id: 2,
            name: "bob".to_string(),
            reality_uuid: "uuid-alice".to_string(),
            awg_public_key: "awg-bob".to_string(),
        });
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::DuplicateUserRealityUuid("uuid-alice".to_string())
        );
    }

    #[test]
    fn empty_entrance_domain_rejected() {
        let mut state = sample_state();
        state.entrance.domain.clear();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::EmptyEntranceDomain
        );
    }

    #[test]
    fn empty_reality_short_ids_rejected() {
        let mut state = sample_state();
        state.entrance.reality.short_ids.clear();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::EmptyRealityShortIds
        );
        // Пустой shortId как элемент списка допустим (клиент без sid).
        state.entrance.reality.short_ids.push(String::new());
        state.validate().unwrap();
    }

    #[test]
    fn zero_probe_sampling_rejected() {
        let mut state = sample_state();
        state.probes.sampling = 0;
        assert_eq!(state.validate().unwrap_err(), StateError::ZeroProbeSampling);
    }

    #[test]
    fn empty_custom_rule_rejected() {
        let mut state = sample_state();
        state.custom_direct.push("   ".to_string());
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::EmptyCustomRule {
                field: "custom_direct"
            }
        );

        let mut state = sample_state();
        state.custom_blocked.push(String::new());
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::EmptyCustomRule {
                field: "custom_blocked"
            }
        );
    }
}
