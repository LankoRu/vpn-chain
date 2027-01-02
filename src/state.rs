//! Модель состояния vpn-chain — единый источник правды для рендеринга.
//!
//! Состояние сериализуется в `state.json` и содержит вход, пользователей,
//! выходы с путями, строгие пины, кастомные правила, параметры проб и
//! маршрут по умолчанию.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Вид пути, закреплённый режимом force (None — перебор очереди).
pub fn force_kind(force: ForceMode) -> Option<PathKind> {
    match force {
        ForceMode::Auto => None,
        ForceMode::Reality => Some(PathKind::Reality),
        ForceMode::Xhttp => Some(PathKind::Xhttp),
        ForceMode::Awg => Some(PathKind::Awg),
    }
}

/// Минимальный fwmark выхода: младшие марки заняты tproxy и служебными
/// таблицами (таблица tproxy — 100, то есть 0x64, ниже этого порога).
pub const FWMARK_BASE: u32 = 0x100;

/// Длина токена персональной подписки (hex-символы = 16 байт энтропии).
pub const SUB_TOKEN_LEN: usize = 32;

/// Токен подписки: ровно [`SUB_TOKEN_LEN`] hex-символов (регистр — lower).
#[must_use]
pub fn is_sub_token(value: &str) -> bool {
    value.len() == SUB_TOKEN_LEN
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Порт управляющей панели по умолчанию (только loopback).
pub const DEFAULT_PANEL_PORT: u16 = 8787;
/// Путь access-лога Xray по умолчанию.
pub const DEFAULT_ACCESS_LOG_PATH: &str = "/var/log/vpn-chain/access.log";
/// Путь снимка состояния контроллера перебора по умолчанию.
pub const DEFAULT_FALLBACK_STATUS_PATH: &str = "/run/vpn-chain/fallback-status.json";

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
    /// Управляющая панель (M9). Отсутствует в старых state.json — берутся
    /// значения по умолчанию.
    #[serde(default)]
    pub panel: Panel,
}

/// Вход на русском VPS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entrance {
    /// Домен входа; он же serverName Reality self-steal.
    pub domain: String,
    pub reality: RealityInbound,
    /// Параметры AWG-входа (UDP/443). Не заданы, пока состояние не
    /// сконфигурировано под userspace AmneziaWG; при наличии пользователей
    /// параметры обязательны.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgInbound>,
    /// IP RU-егресса. В v1 не задан — используется адрес входа.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ru_egress_ip: Option<IpAddr>,
}

/// Параметры AWG-входа (AmneziaWG 3.1, userspace `amneziawg-go`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwgInbound {
    /// Приватный ключ серверного интерфейса входа.
    pub private_key: String,
    /// UDP-порт входа (наружу открыт 443/udp).
    pub listen_port: u16,
    /// Подсеть пиров; адреса пользователей должны в неё входить.
    pub subnet: IpNet,
    /// MTU интерфейса; в `awg setconf` не передаётся.
    pub mtu: u16,
    /// Параметры обфускации 3.1 байт-в-байт, например Jc/Jmin/S1/H1.
    #[serde(default)]
    pub obfuscation: BTreeMap<String, String>,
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
    /// Приватный ключ AWG-клиента, если пару выпускал сервер (m11): тогда в
    /// панели доступен импортируемый конфиг (копировать/скачать). `None` —
    /// ключи на стороне клиента, конфиг не выпускается. Секрет: state — 0600,
    /// в подписку/логи/наружу поле не попадает.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg_client_private_key: Option<String>,
    /// IP-адрес пира на AWG-входе (в подсети [`AwgInbound::subnet`]).
    pub awg_address: IpAddr,
    /// Учётка активна. `false` — пользователь отсутствует в живом конфиге
    /// (клиенты Reality и пиры AWG), но сохраняет identity: включение
    /// возвращает те же ключи, в отличие от ротации `awg client`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Токен персональной подписки (`/sub/<token>`), 32 hex. `None` —
    /// подписка ещё не выпускалась.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_token: Option<String>,
}

impl User {
    /// Пользователь с включённым флагом и без токена подписки — так
    /// добавляются новые учётки и так пишутся тестовые.
    #[must_use]
    pub fn new(
        id: u64,
        name: impl Into<String>,
        reality_uuid: impl Into<String>,
        awg_public_key: impl Into<String>,
        awg_address: IpAddr,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            reality_uuid: reality_uuid.into(),
            awg_public_key: awg_public_key.into(),
            awg_address,
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        }
    }

    /// Email-ярлык клиента Reality: стабилен (по id), поэтому счётчики и
    /// онлайн-карта панели не разъезжаются при переименовании.
    #[must_use]
    pub fn reality_email(&self) -> String {
        format!("user-{}-reality", self.id)
    }
}

/// Зарубежный выход с независимыми путями.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exit {
    pub name: String,
    /// Уникальный fwmark для маршрутизации AWG-пути. Нумерация выходов — с
    /// [`FWMARK_BASE`] (0x100); младшие марки заняты tproxy и служебными
    /// таблицами (совпадение с таблицей tproxy 100 даёт петлю маршрутизации).
    pub fwmark: u32,
    /// Принудительный протокол или автоматический перебор.
    pub force: ForceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp: Option<XhttpPath>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub awg: Option<AwgPath>,
    /// Очередь приоритета путей выхода; None — порядок по умолчанию
    /// reality, xhttp, awg (как в рендере). Используется контроллером
    /// перебора (M6.5) и порядком селекторов балансировщиков.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_order: Option<Vec<PathKind>>,
}

/// Вид пути выхода.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Reality,
    Xhttp,
    Awg,
}

impl PathKind {
    /// Суффикс тега пути (`se-reality` и т.п.).
    pub fn suffix(self) -> &'static str {
        match self {
            PathKind::Reality => "reality",
            PathKind::Xhttp => "xhttp",
            PathKind::Awg => "awg",
        }
    }
}

impl Exit {
    /// Есть ли у выхода такой путь.
    pub fn has_path(&self, kind: PathKind) -> bool {
        match kind {
            PathKind::Reality => self.reality.is_some(),
            PathKind::Xhttp => self.xhttp.is_some(),
            PathKind::Awg => self.awg.is_some(),
        }
    }

    /// Эффективная очередь путей: path_order (только присутствующие пути)
    /// либо порядок перечисления по умолчанию.
    pub fn effective_queue(&self) -> Vec<PathKind> {
        let default = || {
            vec![PathKind::Reality, PathKind::Xhttp, PathKind::Awg]
                .into_iter()
                .filter(|k| self.has_path(*k))
                .collect()
        };
        match &self.path_order {
            None => default(),
            Some(order) => {
                let mut queue: Vec<PathKind> = order
                    .iter()
                    .copied()
                    .filter(|k| self.has_path(*k))
                    .collect();
                // порядок валидирован, но defense-in-depth: не теряем пути
                for kind in default() {
                    if !queue.contains(&kind) {
                        queue.push(kind);
                    }
                }
                queue
            }
        }
    }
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
    /// Публичный ключ Reality для XHTTP поверх Reality (`security=reality`);
    /// None — прежний формат XHTTP поверх TLS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// shortId Reality для XHTTP поверх Reality.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub short_id: String,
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
    pub keepalive: Option<AwgKeepalive>,
    /// Параметры обфускации 3.1 байт-в-байт, например Jc/Jmin/S1/H1.
    #[serde(default)]
    pub obfuscation: BTreeMap<String, String>,
}

/// Фиксированный интервал или диапазон keepalive в секундах.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AwgKeepalive(u16, Option<u16>);

impl From<u16> for AwgKeepalive {
    fn from(value: u16) -> Self {
        Self(value, None)
    }
}

impl FromStr for AwgKeepalive {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let error = "ожидается число u16 или диапазон min-max с положительными границами";
        let Some((min, max)) = value.split_once('-') else {
            return value.parse::<u16>().map(Self::from).map_err(|_| error);
        };
        let min = min.parse::<u16>().map_err(|_| error)?;
        let max = max.parse::<u16>().map_err(|_| error)?;
        if min == 0 || min > max {
            return Err(error);
        }
        Ok(Self(min, Some(max)))
    }
}

impl fmt::Display for AwgKeepalive {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.1 {
            Some(max) => write!(out, "{}-{max}", self.0),
            None => write!(out, "{}", self.0),
        }
    }
}

impl Serialize for AwgKeepalive {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.1.is_some() {
            serializer.collect_str(self)
        } else {
            serializer.serialize_u16(self.0)
        }
    }
}

impl<'de> Deserialize<'de> for AwgKeepalive {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Value {
            Fixed(u16),
            Range(String),
        }

        match Value::deserialize(deserializer)? {
            Value::Fixed(value) => Ok(value.into()),
            Value::Range(value) if value.contains('-') => {
                value.parse().map_err(serde::de::Error::custom)
            }
            Value::Range(_) => Err(serde::de::Error::custom(
                "ожидается число или строка min-max",
            )),
        }
    }
}

/// Строгий пин домена на конкретный выход.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    /// Домен или суффикс домена.
    pub domain: String,
    /// Имя закреплённого выхода.
    pub exit: String,
}

/// Параметры управляющей панели и источников её данных (M9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Panel {
    /// Доступна ли панель (сервис всё равно поднимается только на loopback).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Порт HTTP на loopback.
    #[serde(default = "default_panel_port")]
    pub port: u16,
    /// Access-лог Xray — источник бегущего списка подключений.
    #[serde(default)]
    pub access_log: AccessLog,
    /// Сколько записей подключений держать в памяти (кольцо).
    #[serde(default = "default_ring_size")]
    pub ring_size: usize,
    /// Как часто обновлять снимок источников, сек (TTL кэша).
    #[serde(default = "default_status_ttl")]
    pub status_ttl_secs: u64,
    /// Возраст снимка контроллера, после которого он устарел, сек.
    #[serde(default = "default_stale_after")]
    pub stale_after_secs: u64,
    /// Порог ротации access-лога, МиБ.
    #[serde(default = "default_rotate_mib")]
    pub rotate_mib: u64,
    /// Путь снимка состояния контроллера перебора.
    #[serde(default = "default_fallback_status_path")]
    pub fallback_status_path: PathBuf,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            enabled: true,
            port: DEFAULT_PANEL_PORT,
            access_log: AccessLog::default(),
            ring_size: default_ring_size(),
            status_ttl_secs: default_status_ttl(),
            stale_after_secs: default_stale_after(),
            rotate_mib: default_rotate_mib(),
            fallback_status_path: PathBuf::from(DEFAULT_FALLBACK_STATUS_PATH),
        }
    }
}

/// Access-лог входа: включение и путь.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessLog {
    /// Писать `log.access` в рендере (по умолчанию включено).
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_access_log_path")]
    pub path: PathBuf,
}

impl Default for AccessLog {
    fn default() -> Self {
        Self {
            enabled: true,
            path: PathBuf::from(DEFAULT_ACCESS_LOG_PATH),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_panel_port() -> u16 {
    DEFAULT_PANEL_PORT
}

fn default_access_log_path() -> PathBuf {
    PathBuf::from(DEFAULT_ACCESS_LOG_PATH)
}

fn default_ring_size() -> usize {
    300
}

fn default_status_ttl() -> u64 {
    2
}

fn default_stale_after() -> u64 {
    90
}

fn default_rotate_mib() -> u64 {
    8
}

fn default_fallback_status_path() -> PathBuf {
    PathBuf::from(DEFAULT_FALLBACK_STATUS_PATH)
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
    #[error("у пользователя `{0}` приватный ключ AWG не соответствует публичному")]
    AwgKeyPairMismatch(String),
    #[error("AWG-адрес пира {0} уже используется")]
    DuplicateUserAwgAddress(IpAddr),
    #[error("AWG-адрес пира {peer} пользователя `{user}` вне подсети входа {subnet}")]
    UserAwgAddressOutsideSubnet {
        user: String,
        peer: IpAddr,
        subnet: IpNet,
    },
    #[error("id пользователя должен быть больше нуля")]
    ZeroUserId,
    #[error("у пользователя `{0}` некорректный токен подписки: нужно 32 hex-символа")]
    InvalidUserSubToken(String),
    #[error("токен подписки `{0}` уже используется другой учёткой")]
    DuplicateUserSubToken(String),
    #[error("в подсети AWG-входа {0} не осталось свободных адресов пира")]
    AwgSubnetExhausted(IpNet),
    #[error("есть пользователи, но параметры AWG-входа не заданы")]
    MissingAwgInbound,

    #[error("панель: порт не задан")]
    ZeroPanelPort,
    #[error("панель: путь access-лога не задан")]
    EmptyAccessLogPath,
    #[error("панель: {0} должен быть больше нуля")]
    ZeroPanelValue(&'static str),

    #[error("AWG-вход: приватный ключ не задан")]
    EmptyAwgPrivateKey,
    #[error("AWG-вход: listen-порт не задан")]
    ZeroAwgListenPort,
    #[error("AWG-вход: MTU не задан")]
    ZeroAwgMtu,
    #[error("AWG-вход: параметр обфускации `{key}` имеет пустой ключ или значение")]
    InvalidAwgObfuscation { key: String },
    #[error("AWG-вход: IPv6-подсеть {0} не поддерживается в v1")]
    AwgSubnetIpv6Unsupported(IpNet),
    #[error("AWG-вход: подсеть {0} не содержит хостов (вырожденный префикс)")]
    AwgSubnetWithoutHosts(IpNet),

    #[error("имя выхода не может быть пустым")]
    EmptyExitName,
    #[error("выход с именем `{0}` уже существует")]
    DuplicateExitName(String),
    #[error("fwmark {0} ниже 0x100: младшие марки заняты tproxy и служебными таблицами")]
    FwmarkBelowBase(u32),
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

    #[error("пользователь `{0}` не найден")]
    UserNotFound(String),

    #[error("домен пина не может быть пустым")]
    EmptyPinDomain,
    #[error("пин для домена `{0}` уже существует")]
    DuplicatePin(String),
    #[error("выход `{name}`: path_order ссылается на отсутствующий путь `{path}`")]
    PathOrderMissing { name: String, path: &'static str },
    #[error("выход `{name}`: path_order содержит дубль пути `{path}`")]
    PathOrderDuplicate { name: String, path: &'static str },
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
        if let Some(awg) = &self.entrance.awg {
            awg.validate()?;
        }
        // Пользователь без AWG-входа не имеет пира: состояние неполно.
        if !self.users.is_empty() && self.entrance.awg.is_none() {
            return Err(StateError::MissingAwgInbound);
        }

        // Панель (M9): только значения, без которых источники данных врут.
        if self.panel.port == 0 {
            return Err(StateError::ZeroPanelPort);
        }
        if self.panel.access_log.enabled && self.panel.access_log.path.as_os_str().is_empty() {
            return Err(StateError::EmptyAccessLogPath);
        }
        for (name, value) in [
            ("ring_size", self.panel.ring_size as u64),
            ("status_ttl_secs", self.panel.status_ttl_secs),
            ("stale_after_secs", self.panel.stale_after_secs),
            ("rotate_mib", self.panel.rotate_mib),
        ] {
            if value == 0 {
                return Err(StateError::ZeroPanelValue(name));
            }
        }

        let mut user_names = HashSet::new();
        let mut user_ids = HashSet::new();
        let mut reality_uuids = HashSet::new();
        let mut awg_keys = HashSet::new();
        let mut awg_addresses = HashSet::new();
        let mut sub_tokens = HashSet::new();
        for user in &self.users {
            if user.name.trim().is_empty() {
                return Err(StateError::EmptyUserName);
            }
            if user.id == 0 {
                return Err(StateError::ZeroUserId);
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
            // выпущенный сервером приватник обязан соответствовать публичному
            if let Some(private) = &user.awg_client_private_key {
                let derived = crate::awg::x25519_public(private)
                    .map_err(|_| StateError::AwgKeyPairMismatch(user.name.clone()))?;
                if derived != user.awg_public_key {
                    return Err(StateError::AwgKeyPairMismatch(user.name.clone()));
                }
            }
            if !awg_addresses.insert(user.awg_address) {
                return Err(StateError::DuplicateUserAwgAddress(user.awg_address));
            }
            if let Some(awg) = &self.entrance.awg {
                if !awg.subnet.contains(&user.awg_address) {
                    return Err(StateError::UserAwgAddressOutsideSubnet {
                        user: user.name.clone(),
                        peer: user.awg_address,
                        subnet: awg.subnet,
                    });
                }
            }
            if let Some(token) = &user.sub_token {
                if !is_sub_token(token) {
                    return Err(StateError::InvalidUserSubToken(user.name.clone()));
                }
                if !sub_tokens.insert(token.as_str()) {
                    return Err(StateError::DuplicateUserSubToken(token.clone()));
                }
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

    /// Меняет режим force выхода (общий код для CLI и панели, M9). При
    /// отсутствии такого пути у выхода состояние не меняется.
    pub fn set_force(&mut self, name: &str, force: ForceMode) -> Result<(), StateError> {
        let mut candidate = self.clone();
        let exit = candidate
            .exits
            .iter_mut()
            .find(|exit| exit.name == name)
            .ok_or_else(|| StateError::ExitNotFound(name.to_string()))?;
        if let Some(kind) = force_kind(force) {
            if !exit.has_path(kind) {
                return Err(StateError::ForcedPathMissing {
                    name: name.to_string(),
                    mode: force,
                });
            }
        }
        exit.force = force;
        candidate.validate()?;
        *self = candidate;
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

    /// Меняет AWG-identity пользователя: публичный ключ пира, приватный ключ
    /// клиента (None — очищает: ключи на стороне клиента) и (опционально)
    /// туннельный адрес. Используется выпуском клиентского конфига входа
    /// (`awg client`, действие панели): сервер генерирует пару и записывает
    /// оба ключа, либо принимает ключ, сгенерированный на клиенте.
    ///
    /// Валидация — полным `validate()` на клоне: пустой/дублирующийся ключ,
    /// чужой адрес или неизвестный пользователь отклоняются, состояние при
    /// этом не меняется.
    pub fn set_user_awg_identity(
        &mut self,
        user: &str,
        public_key: &str,
        client_private_key: Option<&str>,
        address: Option<IpAddr>,
    ) -> Result<(), StateError> {
        let mut candidate = self.clone();
        let found = candidate
            .users
            .iter_mut()
            .find(|found| found.name == user)
            .ok_or_else(|| StateError::UserNotFound(user.to_string()))?;
        found.awg_public_key = public_key.trim().to_string();
        found.awg_client_private_key = client_private_key
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        if let Some(address) = address {
            found.awg_address = address;
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Добавляет строгий пин. При ошибке состояние не меняется.
    pub fn add_pin(&mut self, pin: Pin) -> Result<(), StateError> {
        let mut candidate = self.clone();
        candidate.pins.push(pin);
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }

    /// Меняет выход строгого пина (домен прежний). При ошибке состояние не
    /// меняется: несуществующий домен или выход — ошибка валидации.
    pub fn move_pin(&mut self, domain: &str, exit: &str) -> Result<(), StateError> {
        let mut candidate = self.clone();
        let pin = candidate
            .pins
            .iter_mut()
            .find(|pin| pin.domain == domain)
            .ok_or_else(|| StateError::PinNotFound(domain.to_string()))?;
        pin.exit = exit.to_string();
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

impl AwgInbound {
    fn validate(&self) -> Result<(), StateError> {
        if self.private_key.trim().is_empty() {
            return Err(StateError::EmptyAwgPrivateKey);
        }
        if self.listen_port == 0 {
            return Err(StateError::ZeroAwgListenPort);
        }
        if self.mtu == 0 {
            return Err(StateError::ZeroAwgMtu);
        }
        // v1: userspace AWG-вход работает только с IPv4-подсетью.
        if self.subnet.addr().is_ipv6() {
            return Err(StateError::AwgSubnetIpv6Unsupported(self.subnet));
        }
        // /32 не оставляет адреса для интерфейса входа (network + 1).
        if self.subnet.prefix_len() >= self.subnet.max_prefix_len()
            || self.subnet.hosts().next().is_none()
        {
            return Err(StateError::AwgSubnetWithoutHosts(self.subnet));
        }
        for (key, value) in &self.obfuscation {
            if key.trim().is_empty() || value.trim().is_empty() {
                return Err(StateError::InvalidAwgObfuscation { key: key.clone() });
            }
        }
        Ok(())
    }
}

impl Exit {
    fn validate(&self) -> Result<(), StateError> {
        if self.name.trim().is_empty() {
            return Err(StateError::EmptyExitName);
        }
        // Марки ниже 0x100 заняты tproxy и служебными таблицами: ip rule
        // fwmark -> чужая таблица иначе даёт петлю или сносит local-маршрут.
        if self.fwmark < FWMARK_BASE {
            return Err(StateError::FwmarkBelowBase(self.fwmark));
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

        if let Some(order) = &self.path_order {
            let mut seen: HashSet<PathKind> = HashSet::new();
            for kind in order {
                if !self.has_path(*kind) {
                    return Err(StateError::PathOrderMissing {
                        name: self.name.clone(),
                        path: kind.suffix(),
                    });
                }
                if !seen.insert(*kind) {
                    return Err(StateError::PathOrderDuplicate {
                        name: self.name.clone(),
                        path: kind.suffix(),
                    });
                }
            }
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
        if let Some(public_key) = &self.public_key {
            validate_path_field(exit, "xhttp", "public_key", public_key)?;
        }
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
            public_key: None,
            short_id: String::new(),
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
            keepalive: Some(25.into()),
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
            path_order: None,
        }
    }

    fn awg_inbound() -> AwgInbound {
        AwgInbound {
            private_key: "entrance-awg-private-key".to_string(),
            listen_port: 443,
            subnet: "10.9.0.0/24".parse().unwrap(),
            mtu: 1280,
            obfuscation: BTreeMap::from([
                ("Jc".to_string(), "4".to_string()),
                ("Jmin".to_string(), "10".to_string()),
                ("S1".to_string(), "64".to_string()),
            ]),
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
                awg: Some(awg_inbound()),
                ru_egress_ip: None,
            },
            users: vec![User {
                id: 1,
                name: "alice".to_string(),
                reality_uuid: "uuid-alice".to_string(),
                awg_public_key: "awg-alice".to_string(),
                awg_address: "10.9.0.2".parse().unwrap(),
                enabled: true,
                sub_token: None,
                awg_client_private_key: None,
            }],
            exits: vec![sample_exit("se", FWMARK_BASE)],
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
            panel: Panel::default(),
        }
    }

    #[test]
    fn path_order_validation_and_effective_queue() {
        let mut state = sample_state();
        {
            let exit = state.exits.first_mut().unwrap();
            exit.reality = None;
        }
        state.exits[0].path_order = Some(vec![PathKind::Reality]);
        assert!(matches!(
            state.validate(),
            Err(StateError::PathOrderMissing { .. })
        ));
        state.exits[0].path_order = Some(vec![PathKind::Awg, PathKind::Awg]);
        assert!(matches!(
            state.validate(),
            Err(StateError::PathOrderDuplicate { .. })
        ));
        state.exits[0].path_order = Some(vec![PathKind::Awg, PathKind::Xhttp]);
        state.validate().unwrap();
        assert_eq!(
            state.exits[0].effective_queue(),
            vec![PathKind::Awg, PathKind::Xhttp]
        );
        state.exits[0].path_order = None;
        assert_eq!(
            state.exits[0].effective_queue(),
            vec![PathKind::Xhttp, PathKind::Awg]
        );
    }

    #[test]
    fn state_without_path_order_deserializes() {
        let json = sample_state().to_json().unwrap();
        assert!(!json.contains("path_order"));
        let state = State::from_json(&json).unwrap();
        assert_eq!(state.exits[0].path_order, None);
        let back = state.to_json().unwrap();
        assert!(!back.contains("path_order"));
    }

    #[test]
    fn awg_keepalive_json_preserves_number_and_range() {
        for json in ["0", "25", "\"25-35\""] {
            let keepalive: AwgKeepalive = serde_json::from_str(json).unwrap();
            assert_eq!(serde_json::to_string(&keepalive).unwrap(), json);
        }
        for json in [
            "65536",
            "\"35-25\"",
            "\"0-35\"",
            "\"25-65536\"",
            "\"25-\"",
            "\"25\"",
        ] {
            assert!(
                serde_json::from_str::<AwgKeepalive>(json).is_err(),
                "{json}"
            );
        }
    }

    #[test]
    fn awg_entrance_and_peer_address_serde_round_trip() {
        let state = sample_state();
        let json = state.to_json().unwrap();
        assert!(json.contains("\"awg\""));
        assert!(json.contains("\"awg_address\""));
        assert_eq!(State::from_json(&json).unwrap(), state);
    }

    #[test]
    fn state_without_awg_entrance_deserializes() {
        let mut state = sample_state();
        state.entrance.awg = None;
        state.users.clear();
        let json = state.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(value["entrance"].get("awg").is_none());
        assert_eq!(State::from_json(&json).unwrap(), state);
    }

    #[test]
    fn duplicate_user_awg_address_rejected() {
        let mut state = sample_state();
        state.users.push(User {
            id: 2,
            name: "bob".to_string(),
            reality_uuid: "uuid-bob".to_string(),
            awg_public_key: "awg-bob".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
        });
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::DuplicateUserAwgAddress("10.9.0.2".parse().unwrap())
        );
    }

    #[test]
    fn user_awg_address_outside_entrance_subnet_rejected() {
        let mut state = sample_state();
        state.users[0].awg_address = "10.10.0.2".parse().unwrap();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::UserAwgAddressOutsideSubnet {
                user: "alice".to_string(),
                peer: "10.10.0.2".parse().unwrap(),
                subnet: "10.9.0.0/24".parse().unwrap(),
            }
        );
    }

    #[test]
    fn users_without_awg_entrance_rejected() {
        let mut state = sample_state();
        state.entrance.awg = None;
        assert_eq!(state.validate().unwrap_err(), StateError::MissingAwgInbound);
    }

    #[test]
    fn invalid_awg_entrance_parameters_rejected() {
        let mut state = sample_state();
        state.entrance.awg.as_mut().unwrap().private_key.clear();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::EmptyAwgPrivateKey
        );

        let mut state = sample_state();
        state.entrance.awg.as_mut().unwrap().listen_port = 0;
        assert_eq!(state.validate().unwrap_err(), StateError::ZeroAwgListenPort);

        let mut state = sample_state();
        state.entrance.awg.as_mut().unwrap().mtu = 0;
        assert_eq!(state.validate().unwrap_err(), StateError::ZeroAwgMtu);

        let mut state = sample_state();
        state
            .entrance
            .awg
            .as_mut()
            .unwrap()
            .obfuscation
            .insert("Jc".to_string(), String::new());
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::InvalidAwgObfuscation {
                key: "Jc".to_string()
            }
        );
    }

    #[test]
    fn ipv6_awg_subnet_rejected() {
        let mut state = sample_state();
        state.entrance.awg.as_mut().unwrap().subnet = "fd00::/64".parse().unwrap();
        state.users[0].awg_address = "fd00::2".parse().unwrap();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::AwgSubnetIpv6Unsupported("fd00::/64".parse().unwrap())
        );
    }

    #[test]
    fn awg_subnet_without_hosts_rejected() {
        let mut state = sample_state();
        state.entrance.awg.as_mut().unwrap().subnet = "10.9.0.2/32".parse().unwrap();
        state.users[0].awg_address = "10.9.0.2".parse().unwrap();
        assert_eq!(
            state.validate().unwrap_err(),
            StateError::AwgSubnetWithoutHosts("10.9.0.2/32".parse().unwrap())
        );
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
        let error = state.add_exit(sample_exit("se", 0x200)).unwrap_err();
        assert_eq!(error, StateError::DuplicateExitName("se".to_string()));
        assert_eq!(state, before);
    }

    #[test]
    fn duplicate_fwmark_rejected_without_mutation() {
        let mut state = sample_state();
        let before = state.clone();
        let error = state.add_exit(sample_exit("nl", FWMARK_BASE)).unwrap_err();
        assert_eq!(error, StateError::DuplicateFwmark(FWMARK_BASE));
        assert_eq!(state, before);
    }

    #[test]
    fn fwmark_below_base_rejected_without_mutation() {
        // 100 — десятичное, совпадает с таблицей tproxy 100 (0x64 < 0x100).
        for mark in [0, 1, 2, 100, FWMARK_BASE - 1] {
            let mut state = sample_state();
            let before = state.clone();
            let error = state.add_exit(sample_exit("nl", mark)).unwrap_err();
            assert_eq!(error, StateError::FwmarkBelowBase(mark));
            assert_eq!(state, before);
        }
    }

    #[test]
    fn fwmark_at_base_accepted() {
        let mut state = sample_state();
        state.exits.clear();
        state.add_exit(sample_exit("se", FWMARK_BASE)).unwrap();
        assert_eq!(state.exits[0].fwmark, FWMARK_BASE);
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
        state.add_exit(sample_exit("nl", FWMARK_BASE + 1)).unwrap();
        assert_eq!(state.exits.len(), 2);
        let removed = state.remove_exit("nl").unwrap();
        assert_eq!(removed.name, "nl");
        assert_eq!(state.exits.len(), 1);
    }

    #[test]
    fn add_and_remove_pin() {
        let mut state = sample_state();
        state.add_exit(sample_exit("nl", FWMARK_BASE + 1)).unwrap();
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

    /// Выпущенный сервером приватник обязан соответствовать публичному (m11).
    #[test]
    fn awg_client_private_key_must_match_public() {
        let (private, public) = crate::awg::generate_awg_keypair().unwrap();
        let mut state = sample_state();
        // согласованная пара проходит
        state
            .set_user_awg_identity("alice", &public, Some(&private), None)
            .unwrap();
        assert_eq!(
            state.users[0].awg_client_private_key.as_deref(),
            Some(private.as_str())
        );
        // чужой публичный ключ при сохранённом приватнике — отказ
        let mut broken = state.clone();
        broken.users[0].awg_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        assert_eq!(
            broken.validate().unwrap_err(),
            StateError::AwgKeyPairMismatch("alice".to_string())
        );
        // пустой приватник трактуется как «ключей сервера нет»
        state
            .set_user_awg_identity("alice", "awg-alice", Some("  "), None)
            .unwrap();
        assert_eq!(state.users[0].awg_client_private_key, None);
    }

    #[test]
    fn set_user_awg_identity_validates_without_mutation() {
        let mut state = sample_state();
        state
            .set_user_awg_identity("alice", "new-public-key", None, None)
            .unwrap();
        assert_eq!(state.users[0].awg_public_key, "new-public-key");
        // остальные поля не тронуты
        assert_eq!(state.users[0].reality_uuid, "uuid-alice");
        assert_eq!(
            state.users[0].awg_address,
            "10.9.0.2".parse::<IpAddr>().unwrap()
        );

        // неизвестный пользователь
        let before = state.clone();
        assert_eq!(
            state
                .set_user_awg_identity("bob", "key", None, None)
                .unwrap_err(),
            StateError::UserNotFound("bob".to_string())
        );
        // пустой ключ
        assert_eq!(
            state
                .set_user_awg_identity("alice", "  ", None, None)
                .unwrap_err(),
            StateError::EmptyUserAwgPublicKey("alice".to_string())
        );
        // адрес вне подсети входа
        assert_eq!(
            state
                .set_user_awg_identity("alice", "key", None, Some("10.10.0.9".parse().unwrap()),)
                .unwrap_err(),
            StateError::UserAwgAddressOutsideSubnet {
                user: "alice".to_string(),
                peer: "10.10.0.9".parse().unwrap(),
                subnet: state.entrance.awg.as_ref().unwrap().subnet,
            }
        );
        assert_eq!(state, before, "при ошибке состояние не меняется");
    }

    #[test]
    fn move_pin_changes_exit_only() {
        let mut state = sample_state();
        state.add_exit(sample_exit("nl", FWMARK_BASE + 1)).unwrap();
        let before = state.clone();
        state.move_pin("example.com", "nl").unwrap();
        assert_eq!(state.pins.len(), 1);
        assert_eq!(state.pins[0].domain, "example.com");
        assert_eq!(state.pins[0].exit, "nl");
        // несуществующий домен / выход — ошибка, состояние не тронуто
        let after_move = state.clone();
        assert_eq!(
            state.move_pin("nope.example", "nl").unwrap_err(),
            StateError::PinNotFound("nope.example".to_string())
        );
        assert_eq!(
            state.move_pin("example.com", "zz").unwrap_err(),
            StateError::PinTargetMissing("zz".to_string())
        );
        assert_eq!(state, after_move);
        assert_ne!(before, state);
    }

    #[test]
    fn force_mode_requires_matching_path() {
        let mut exit = sample_exit("nl", FWMARK_BASE + 1);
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
        let mut exit = sample_exit("nl", FWMARK_BASE + 1);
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
        let mut exit = sample_exit("nl", FWMARK_BASE + 1);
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
            awg_address: "10.9.0.3".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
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
            awg_address: "10.9.0.3".parse().unwrap(),
            enabled: true,
            sub_token: None,
            awg_client_private_key: None,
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

    #[test]
    fn panel_section_defaults_and_validation() {
        // старый state.json без секции panel читается с дефолтами
        let json = serde_json::to_string(&sample_state()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["panel"]["port"], DEFAULT_PANEL_PORT);
        assert_eq!(value["panel"]["access_log"]["enabled"], true);
        assert_eq!(
            value["panel"]["access_log"]["path"],
            DEFAULT_ACCESS_LOG_PATH
        );
        assert_eq!(value["panel"]["ring_size"], 300);
        // state.json без секции panel (формат до M9) читается с дефолтами
        let mut legacy: serde_json::Value = serde_json::from_str(&json).unwrap();
        legacy.as_object_mut().unwrap().remove("panel");
        let from_legacy: State = serde_json::from_value(legacy).unwrap();
        assert_eq!(from_legacy.panel, Panel::default());
        from_legacy.validate().unwrap();

        // валидация: нулевой порт, пустой путь лога, нулевые размеры
        let mut state = sample_state();
        state.panel.port = 0;
        assert!(matches!(state.validate(), Err(StateError::ZeroPanelPort)));
        state.panel.port = DEFAULT_PANEL_PORT;
        state.panel.access_log.path = PathBuf::new();
        assert!(matches!(
            state.validate(),
            Err(StateError::EmptyAccessLogPath)
        ));
        state.panel.access_log.enabled = false;
        state.validate().unwrap();
        state.panel.access_log.enabled = true;
        state.panel.access_log.path = PathBuf::from("/var/log/vpn-chain/access.log");
        state.panel.ring_size = 0;
        assert!(matches!(
            state.validate(),
            Err(StateError::ZeroPanelValue("ring_size"))
        ));
        state.panel.ring_size = 300;
        state.panel.rotate_mib = 0;
        assert!(matches!(
            state.validate(),
            Err(StateError::ZeroPanelValue("rotate_mib"))
        ));
    }

    #[test]
    fn panel_roundtrip_keeps_custom_values() {
        let mut state = sample_state();
        state.panel.port = 9999;
        state.panel.ring_size = 50;
        state.panel.access_log.path = PathBuf::from("/tmp/a.log");
        state.panel.fallback_status_path = PathBuf::from("/tmp/fb.json");
        let json = serde_json::to_string(&state).unwrap();
        let back: State = serde_json::from_str(&json).unwrap();
        assert_eq!(back, state);
    }
}
