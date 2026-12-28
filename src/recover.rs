//! Детерминированный восстановитель путей выхода (M7).
//!
//! Периодически диагностирует выходы (данные — пробы из модуля `fallback`,
//! плюс AWG-handshake, SSH и проверка «из-за рубежа» через другой живой
//! выход), классифицирует отказ и запускает лестницу ротации выделенных
//! chain-инбаундов: SNI/dest Reality → path XHTTP → регенерация ключей →
//! карантин. Строгие лимиты: не трогать HEALTHY, backoff между шагами,
//! ≤6 шагов/сутки; при IP-бане/падении сервера ротации нет — только карантин
//! и редкий пересмотр. Никаких LLM: всё детерминированно и на моках тестиемо.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::awg_apply::CommandRunner;
use crate::fallback::{PathProbe, SocksHttpGetProbe};
use crate::render::probe_plan;
use crate::state::{PathKind, State};

pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(60);
pub const DEFAULT_STEP_BACKOFF: Duration = Duration::from_secs(900);
pub const DEFAULT_MAX_STEPS_PER_DAY: u32 = 6;
pub const QUARANTINE_IP_BAN: Duration = Duration::from_secs(3600);
pub const QUARANTINE_SERVER_DOWN: Duration = Duration::from_secs(1800);

/// Состояние выхода в глазах восстановителя.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoverState {
    Healthy,
    Degraded,
    Dead,
    Quarantine,
}

/// Классификация отказа (диагноз последнего цикла).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnosis {
    /// Выход обслуживает.
    Ok,
    /// RU без интернета — никакие действия не выполняются.
    NetworkDown,
    /// Рукопожатие есть, данные режутся — ротация помогает.
    ProtocolBlock,
    /// Выход жив «снаружи», но недоступен из РФ — ротация бесполезна, бан IP.
    IpBan,
    /// Сервер недоступен ничем — только ждать/чистить вручную.
    ServerDown,
}

/// Один шаг лестницы ротации.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LadderStep {
    RealitySni,
    XhttpPath,
    RealityRekey,
    Quarantine,
}

impl LadderStep {
    pub fn name(self) -> &'static str {
        match self {
            LadderStep::RealitySni => "reality-sni",
            LadderStep::XhttpPath => "xhttp-path",
            LadderStep::RealityRekey => "reality-rekey",
            LadderStep::Quarantine => "quarantine",
        }
    }
}

/// Пер-выходная запись recover.json.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitRecover {
    pub state: RecoverState,
    /// Unix-time перехода в текущее состояние.
    pub since: u64,
    /// Счётчик шагов за текущие сутки.
    pub steps_today: u32,
    /// Unix-time последнего шага (None — шагов не было).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_step_at: Option<u64>,
    /// Unix-time конца карантина (только для Quarantine).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_until: Option<u64>,
    /// Шаги лестницы, уже выполненные в текущем эпизоде (сбрасываются при Ok).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps_done: Vec<LadderStep>,
    /// Последний диагноз человекочитаемо.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_diag: Option<String>,
}

/// Настройки восстановителя и его состояние (один файл, 0600).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverFile {
    #[serde(default)]
    pub exits: BTreeMap<String, ExitRecover>,
    /// SSH-хост управления выходом (`user@host`), нужен ротатору и ssh-пробе.
    #[serde(default)]
    pub ssh_hosts: BTreeMap<String, String>,
    /// Публичный https-адрес выхода для проверки «жив ли он снаружи».
    #[serde(default)]
    pub public_urls: BTreeMap<String, String>,
    /// Уведомления в Telegram (опционально; секреты — только на сервере).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<NotifyConfig>,
}

/// Конфигурация Telegram-уведомлений.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyConfig {
    pub bot_token: String,
    pub chat_id: String,
}

impl RecoverFile {
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|e| format!("recover.json: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("чтение recover.json: {e}")),
        }
    }

    /// Атомарная запись 0600 (паттерн save_state).
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())? + "\n";
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("запись recover.json: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, path).map_err(|e| format!("rename recover.json: {e}"))?;
        Ok(())
    }

    fn entry(&mut self, exit: &str, now: u64) -> &mut ExitRecover {
        self.exits.entry(exit.to_string()).or_insert(ExitRecover {
            state: RecoverState::Healthy,
            since: now,
            steps_today: 0,
            last_step_at: None,
            quarantine_until: None,
            steps_done: Vec::new(),
            last_diag: None,
        })
    }
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const fn day_of(secs: u64) -> u64 {
    secs / 86_400
}

/// Пороги деградации: диагноз «плохо» подряд N циклов — только тогда действие.
pub const DEGRADED_THRESHOLD: u32 = 2;

/// Параметры цикла восстановителя.
#[derive(Debug, Clone)]
pub struct RecoverConfig {
    pub step_backoff: Duration,
    pub max_steps_per_day: u32,
    pub degraded_threshold: u32,
}

impl Default for RecoverConfig {
    fn default() -> Self {
        Self {
            step_backoff: DEFAULT_STEP_BACKOFF,
            max_steps_per_day: DEFAULT_MAX_STEPS_PER_DAY,
            degraded_threshold: DEGRADED_THRESHOLD,
        }
    }
}

/// Данные для классификации: собирает диагност, в тестах — моки.
#[derive(Debug, Clone, Default)]
pub struct ExitSignals {
    /// Хоть один путь выхода дочитал 64 КБ.
    pub any_data_ok: bool,
    /// Хоть один путь делает TLS-рукопожатие (малый объём проходит).
    pub any_handshake_ok: bool,
    /// AWG-путь свежий handshake (нет AWG-пути — false).
    pub awg_handshake: bool,

    pub ssh_ok: bool,
    /// Выход проверен через другой живой выход (None — проверять нечем).
    pub reachable_from_abroad: Option<bool>,
    pub local_net: bool,
}

/// Классификация по сигнале — чистая функция, покрыта тестами.
pub fn classify(signals: &ExitSignals) -> Diagnosis {
    if !signals.local_net {
        return Diagnosis::NetworkDown;
    }
    if signals.any_data_ok {
        return Diagnosis::Ok;
    }
    if signals.any_handshake_ok {
        // рукопожатие есть, данные не идут → протокол/SNI под заморозкой.
        return Diagnosis::ProtocolBlock;
    }
    match (signals.ssh_ok, signals.reachable_from_abroad) {
        (false, Some(true)) => Diagnosis::IpBan,
        (false, _) => Diagnosis::ServerDown,
        (true, Some(true)) => Diagnosis::IpBan,
        (true, _) => Diagnosis::ProtocolBlock,
    }
}

/// Диагност выходов: реальная реализация ходит пробой/ssh/awg; тесты — мок.
pub trait Diagnost {
    fn signals(&mut self, exit_name: &str, ports: &[(PathKind, u16)]) -> ExitSignals;
}

/// Реальный диагност поверх fallback-проб, SSH и `awg show`.
pub struct SystemDiagnost<'a> {
    pub runner: &'a dyn CommandRunner,
    /// Большая проба: 64 КБ через тестовый SOCKS пути.
    pub probe: SocksHttpGetProbe,
    /// Малая проба (рукопожатие + несколько КБ) отдельно от 64 КБ.
    pub small_probe: SocksHttpGetProbe,
    /// Реквизиты из recover.json.
    pub ssh_hosts: BTreeMap<String, String>,
    pub public_urls: BTreeMap<String, String>,
    pub ssh_timeout: Duration,
    /// Полный план проб (выход, вид, порт) — обновляется оркестратором
    /// перед каждым циклом; нужен для cross-check «снаружи».
    pub all_paths: Vec<(String, PathKind, u16)>,
}

impl Diagnost for SystemDiagnost<'_> {
    fn signals(&mut self, exit_name: &str, ports: &[(PathKind, u16)]) -> ExitSignals {
        let mut s = ExitSignals::default();
        for (kind, port) in ports {
            if self.probe.alive(*port) {
                s.any_data_ok = true;
                s.any_handshake_ok = true;
            } else if self.small_probe.alive(*port) {
                s.any_handshake_ok = true;
            }
            if *kind == PathKind::Awg {
                let iface = format!("awg-{exit_name}");
                if let Ok(o) = self
                    .runner
                    .run("awg", &["show", &iface, "latest-handshake"])
                {
                    s.awg_handshake = o
                        .stdout
                        .trim()
                        .parse::<u64>()
                        .is_ok_and(|t| now_secs().saturating_sub(t) < 180);
                }
            }
        }
        s.local_net = self.small_probe.alive_known_direct();
        if let Some(url) = self.public_urls.get(exit_name) {
            let other = self.all_paths.iter().find(|(exit, kind, port)| {
                exit != exit_name && *kind != PathKind::Awg && self.probe.alive(*port)
            });
            if let Some((_, _, port)) = other {
                s.reachable_from_abroad = Some(https_via_socks_ok(
                    self.runner,
                    url,
                    *port,
                    self.ssh_timeout,
                ));
            }
        }
        if let Some(host) = self.ssh_hosts.get(exit_name) {
            let timeout = self.ssh_timeout.as_secs().to_string();
            let out = self.runner.run(
                "ssh",
                &[
                    "-o",
                    "BatchMode=yes",
                    "-o",
                    &format!("ConnectTimeout={timeout}"),
                    host,
                    "true",
                ],
            );
            s.ssh_ok = out.is_ok_and(|o| o.code == 0);
        }
        s
    }
}

/// Жив ли публичный https-адрес выхода через SOCKS другого выхода
/// (curl без проверки серта — важен факт TLS-рукопожатия и 2xx/4xx ответа).
fn https_via_socks_ok(
    runner: &dyn CommandRunner,
    url: &str,
    socks_port: u16,
    timeout: Duration,
) -> bool {
    let proxy = format!("socks5h://127.0.0.1:{socks_port}");
    let max = timeout.as_secs().to_string();
    runner
        .run(
            "curl",
            &[
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--max-time",
                &max,
                "--proxy",
                &proxy,
                "-k",
                url,
            ],
        )
        .map(|o| o.code == 0 && o.stdout.trim() != "000")
        .unwrap_or(false)
}

/// Расширение пробы: проверка локального интернета напрямую (мимо туннелей).
pub trait DirectProbe {
    fn alive_known_direct(&self) -> bool;
}

impl DirectProbe for SocksHttpGetProbe {
    fn alive_known_direct(&self) -> bool {
        direct_http_ok(&self.url, self.timeout, self.min_body_bytes)
    }
}

fn direct_http_ok(url: &str, timeout: Duration, min_bytes: usize) -> bool {
    let Some((host, port, path)) = url_host_port_path(url) else {
        return false;
    };
    let Ok(addrs) = std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port)) else {
        return false;
    };
    for addr in addrs {
        if let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, timeout) {
            let _ = stream.set_read_timeout(Some(timeout));
            if write_and_count(&mut stream, &host, &path) >= min_bytes {
                return true;
            }
        }
    }
    false
}

fn write_and_count(stream: &mut std::net::TcpStream, host: &str, path: &str) -> usize {
    use std::io::{Read, Write};
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if stream.write_all(request.as_bytes()).is_err() {
        return 0;
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 200_000 {
                    break;
                }
            }
        }
    }
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| buf.len() - i - 4)
        .unwrap_or(0)
}

fn url_host_port_path(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = authority
        .rsplit_once(':')
        .filter(|(_, p)| p.chars().all(char::is_numeric))
        .unwrap_or((authority, "80"));
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?, format!("/{path}")))
}

/// Итог шага: описание для журнала + новые реквизиты для state RU.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationInfo {
    pub log: String,
    pub reality_sni: Option<String>,
    pub reality_pbk: Option<String>,
    pub reality_sid: Option<String>,
    pub xhttp_path: Option<String>,
}

/// Ротатор: конкретные шаги переконфигурации chain-инбаундов выхода.
pub trait Rotator {
    /// Какие шаги доступны сейчас (реальность: есть ли xhttp-инбаунд и т.п.).
    fn available(&mut self) -> Vec<LadderStep>;
    /// Применить шаг.
    fn apply_step(&mut self, step: LadderStep) -> Result<RotationInfo, String>;
}

/// Ротатор 3x-ui-выхода (панель на loopback через SSH), паттерны из provision.
pub struct XuiRotator {
    pub runner: Box<dyn CommandRunner>,
    pub creds: crate::provision::ExitCreds,
}

const SNI_POOL: [&str; 6] = [
    "www.google.com",
    "www.youtube.com",
    "accounts.google.com",
    "www.microsoft.com",
    "update.microsoft.com",
    "www.apple.com",
];

/// Полный объект для `POST inbounds/update`: поля строки панели как есть,
/// settings/sniffing — JSON-строками (биндинг 3x-ui требует полный `model.Inbound`),
/// streamSettings — подменённый.
pub(crate) fn build_update_body(
    row: &serde_json::Value,
    stream: &serde_json::Value,
) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    for key in [
        "id",
        "up",
        "port",
        "protocol",
        "listen",
        "tag",
        "remark",
        "enable",
        "expiry",
        "additionalNotes",
        "clientIps",
    ] {
        if let Some(v) = row.get(key).filter(|v| !v.is_null()) {
            body.insert(key.to_string(), v.clone());
        }
    }
    for key in ["settings", "sniffing"] {
        let v = crate::provision::nested_json(row, key);
        if !v.is_null() {
            body.insert(key.to_string(), serde_json::Value::String(v.to_string()));
        }
    }
    body.insert(
        "streamSettings".to_string(),
        serde_json::Value::String(stream.to_string()),
    );
    serde_json::Value::Object(body)
}

impl XuiRotator {
    fn chain_inbound(&mut self, remark: &str) -> Result<(i64, serde_json::Value), String> {
        let list = crate::provision::list_inbounds(&*self.runner, &self.creds)?;
        let inbound = list
            .into_iter()
            .find(|i| i.get("remark").and_then(|r| r.as_str()) == Some(remark))
            .ok_or_else(|| format!("нет инбаунда {remark} на выходе"))?;
        let id = inbound
            .get("id")
            .and_then(serde_json::Value::as_i64)
            .ok_or("у инбаунда нет id")?;
        Ok((id, inbound))
    }

    fn update_inbound(
        &mut self,
        id: i64,
        row: &serde_json::Value,
        stream: &serde_json::Value,
    ) -> Result<(), String> {
        let body = build_update_body(row, stream).to_string();
        crate::provision::api(
            &*self.runner,
            &self.creds,
            "POST",
            &format!("/inbounds/update/{id}"),
            Some(&body),
        )
        .map(|_| ())
    }

    /// Обновляет маркерный блок SNI-карты nginx выхода (новый reality sni +
    /// существующий xhttp, если есть). Ошибка — сигнал оператору: панель уже
    // применяла конфиг, откатывать ротацию опаснее, чем довести карту вручную.
    fn sync_sni_map(&mut self, reality_sni: &str, reality_port: u16) -> Result<(), String> {
        let mut markers = BTreeMap::from([(
            reality_sni.to_string(),
            format!("vpn_chain_r{reality_port}"),
        )]);
        if let Ok((_, x)) = self.chain_inbound("vpn-chain-xhttp") {
            let stream = crate::provision::nested_json(&x, "streamSettings");
            if let Some(sni) = stream["realitySettings"]["serverNames"][0].as_str() {
                let port = x
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                markers.insert(sni.to_string(), format!("vpn_chain_x{port}"));
            }
        }
        let script = crate::provision::nginx_map_script(&markers, crate::provision::SNI_MAP_PATH);
        crate::provision::ssh(&*self.runner, &self.creds.host, &script)?;
        crate::provision::ssh(
            &*self.runner,
            &self.creds.host,
            "nginx -t && systemctl reload nginx",
        )
        .map(|_| ())
    }
}

impl Rotator for XuiRotator {
    fn available(&mut self) -> Vec<LadderStep> {
        let mut steps = vec![LadderStep::RealitySni];
        if self
            .chain_inbound("vpn-chain-xhttp")
            .map(|_| true)
            .unwrap_or(false)
        {
            steps.push(LadderStep::XhttpPath);
        }
        steps.push(LadderStep::RealityRekey);
        steps.push(LadderStep::Quarantine);
        steps
    }

    fn apply_step(&mut self, step: LadderStep) -> Result<RotationInfo, String> {
        use crate::provision::gen_keys;
        match step {
            LadderStep::RealitySni => {
                let (id, inbound) = self.chain_inbound("vpn-chain-reality")?;
                let stream: serde_json::Value =
                    crate::provision::nested_json(&inbound, "streamSettings");
                let current = stream["realitySettings"]["serverNames"][0]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let next = SNI_POOL
                    .into_iter()
                    .find(|s| *s != current)
                    .ok_or("нет свободных SNI-доноров")?;
                let mut patch = stream.clone();
                patch["realitySettings"]["serverNames"] = serde_json::json!([next]);
                self.update_inbound(id, &inbound, &patch)?;
                let port = inbound
                    .get("port")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0) as u16;
                let mut log = format!("reality sni: {current} -> {next}");
                if let Err(e) = self.sync_sni_map(next, port) {
                    log.push_str(&format!("; ВНИМАНИЕ: SNI-карта не обновлена: {e}"));
                }
                Ok(RotationInfo {
                    log,
                    reality_sni: Some(next.to_string()),
                    ..Default::default()
                })
            }
            LadderStep::XhttpPath => {
                let (id, inbound) = self.chain_inbound("vpn-chain-xhttp")?;
                let stream: serde_json::Value =
                    crate::provision::nested_json(&inbound, "streamSettings");
                let mut patch = stream.clone();
                let new_path = format!("/{}", uuid_simple());
                patch["xhttpSettings"]["path"] = serde_json::json!(new_path);
                self.update_inbound(id, &inbound, &patch)?;
                Ok(RotationInfo {
                    log: format!("xhttp path -> {new_path}"),
                    xhttp_path: Some(new_path),
                    ..Default::default()
                })
            }
            LadderStep::RealityRekey => {
                let (id, inbound) = self.chain_inbound("vpn-chain-reality")?;
                let stream: serde_json::Value =
                    crate::provision::nested_json(&inbound, "streamSettings");
                let (priv_key, pub_key) = gen_keys(&*self.runner, &self.creds.host)?;
                let sid = format!("{:08x}", rand_u32());
                let mut patch = stream.clone();
                patch["realitySettings"]["privateKey"] = serde_json::json!(priv_key);
                patch["realitySettings"]["shortIds"] = serde_json::json!([sid]);
                self.update_inbound(id, &inbound, &patch)?;
                Ok(RotationInfo {
                    log: format!("reality rekeyed: sid={sid}"),
                    reality_pbk: Some(pub_key),
                    reality_sid: Some(sid),
                    ..Default::default()
                })
            }
            LadderStep::Quarantine => Ok(RotationInfo {
                log: "карантин".to_string(),
                ..Default::default()
            }),
        }
    }
}

fn uuid_simple() -> String {
    std::fs::read_to_string("/proc/sys/kernel/random/uuid")
        .map(|s| s.trim().replace('-', ""))
        .unwrap_or_else(|_| format!("{:016x}", rand_u32() as u64 * rand_u32() as u64))
}

fn rand_u32() -> u32 {
    let mut bytes = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = f.read_exact(&mut bytes);
    }
    u32::from_le_bytes(bytes)
}

/// События и решения цикла — для журнала и CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub exit: String,
    pub summary: String,
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub actions: Vec<Action>,
    pub diagnoses: BTreeMap<String, Diagnosis>,
}

/// Один цикл диагностики+действий для всех выходов. Чистая оркестрация:
/// пробы/ротацию/запись состояния делают внедрённые объекты.
#[allow(clippy::too_many_arguments)]
pub fn cycle(
    state: &State,
    file: &mut RecoverFile,
    config: &RecoverConfig,
    diagnostics: &mut dyn Diagnost,
    rotator_for: &mut dyn FnMut(&str) -> Option<Box<dyn Rotator>>,
    persist: &mut dyn FnMut(&mut State) -> Result<(), String>,
    notify: &mut dyn FnMut(&str),
    dry_run: bool,
    now: u64,
) -> Outcome {
    let mut out = Outcome::default();
    let plan = match probe_plan(state) {
        Ok(p) => p,
        Err(e) => {
            out.actions.push(Action {
                exit: "-".into(),
                summary: format!("план проб недоступен: {e}"),
            });
            return out;
        }
    };
    // Проход 1: диагностика всех выходов (до любых действий).
    let mut evals: Vec<(String, Diagnosis)> = Vec::new();
    for exit in &state.exits {
        let ports: Vec<(PathKind, u16)> = plan
            .iter()
            .filter(|p| p.exit == exit.name)
            .map(|p| (p.kind, p.socks_port))
            .collect();
        if ports.is_empty() {
            continue;
        }
        let signals = diagnostics.signals(&exit.name, &ports);
        let diagnosis = classify(&signals);
        out.diagnoses.insert(exit.name.clone(), diagnosis);
        evals.push((exit.name.clone(), diagnosis));
    }
    // Гейт массовой деградации: все выходы плохие одновременно — признак
    // сбоя канала RU, а не целей; ротация бессмысленна и вредна.
    let bad = evals
        .iter()
        .filter(|(_, d)| !matches!(d, Diagnosis::Ok | Diagnosis::NetworkDown))
        .count();
    let mass_gate = evals.len() >= 2 && bad == evals.len();
    // Проход 2: действия.
    for (name, diagnosis) in evals {
        let exit = state
            .exits
            .iter()
            .find(|e| e.name == name)
            .expect("известный выход");
        let entry = file.entry(&name, now);
        if mass_gate && !matches!(diagnosis, Diagnosis::Ok | Diagnosis::NetworkDown) {
            let was = entry.last_diag.clone().unwrap_or_default();
            entry.state = if entry.state == RecoverState::Healthy {
                RecoverState::Degraded
            } else {
                entry.state
            };
            entry.last_diag = Some("mass-degradation (ротация приостановлена)".to_string());
            if !was.starts_with("mass-degradation") {
                out.actions.push(Action {
                    exit: name.clone(),
                    summary: "все выходы деградировали одновременно — деград канала RU, ротация приостановлена".to_string(),
                });
                notify(&format!(
                    "recover: массовая деградация выходов ({name} и др.) — проверьте канал RU, ротация приостановлена"
                ));
            }
            continue;
        }

        match diagnosis {
            Diagnosis::Ok => {
                entry.steps_done.clear();
                if entry.state != RecoverState::Healthy {
                    entry.state = RecoverState::Healthy;
                    entry.since = now;
                    entry.quarantine_until = None;
                    out.actions.push(Action {
                        exit: exit.name.clone(),
                        summary: "восстановлен (пробы проходят)".into(),
                    });
                    notify(&format!("recover: {} восстановлен", exit.name));
                }
                entry.last_diag = Some("ok".into());
                continue;
            }
            Diagnosis::NetworkDown => {
                entry.last_diag = Some("RU без интернета — действия отложены".into());
                out.actions.push(Action {
                    exit: exit.name.clone(),
                    summary: "локальная сеть недоступна: цикл пропущен".into(),
                });
                continue;
            }
            Diagnosis::IpBan | Diagnosis::ServerDown => {
                // Ротация на забаненном IP только шумит: карантин без шагов.
                if entry.state != RecoverState::Quarantine {
                    let until = now
                        + match diagnosis {
                            Diagnosis::IpBan => QUARANTINE_IP_BAN,
                            _ => QUARANTINE_SERVER_DOWN,
                        }
                        .as_secs();
                    entry.state = RecoverState::Quarantine;
                    entry.since = now;
                    entry.quarantine_until = Some(until);
                    let reason = match diagnosis {
                        Diagnosis::IpBan => "IP недоступен из РФ, жив снаружи",
                        _ => "сервер недоступен, включая SSH",
                    };
                    entry.last_diag = Some(reason.into());
                    out.actions.push(Action {
                        exit: exit.name.clone(),
                        summary: format!("карантин: {reason}"),
                    });
                    notify(&format!("recover: {} в карантине: {reason}", exit.name));
                }
                continue;
            }
            Diagnosis::ProtocolBlock => {}
        }

        // ProtocolBlock: деградация → через порог начинаем лестницу.
        let bad_before = entry
            .last_diag
            .as_deref()
            .is_some_and(|d| d.starts_with("protocol-block"));
        if !bad_before {
            entry.last_diag = Some("protocol-block (наблюдаю)".into());
            if entry.state == RecoverState::Healthy {
                entry.state = RecoverState::Degraded;
                entry.since = now;
            }
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: "подозрение на заморозку протокола".into(),
            });
            continue;
        }
        if let Some(until) = entry.quarantine_until {
            if now < until {
                continue; // карантин ещё действует
            }
        }
        if entry.state != RecoverState::Dead {
            entry.state = RecoverState::Dead;
            entry.since = now;
        }
        if day_of(now) != day_of(entry.last_step_at.unwrap_or(0)) {
            entry.steps_today = 0;
        }
        if let Some(last) = entry.last_step_at {
            if now - last < config.step_backoff.as_secs() {
                continue;
            }
        }
        if entry.steps_today >= config.max_steps_per_day {
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: format!(
                    "лимит {} шагов/сутки исчерпан — карантин",
                    config.max_steps_per_day
                ),
            });
            entry.state = RecoverState::Quarantine;
            entry.quarantine_until = Some(now + QUARANTINE_IP_BAN.as_secs());
            notify(&format!(
                "recover: {} — лимит ротаций/сутки, карантин",
                exit.name
            ));
            continue;
        }
        let Some(mut rotator) = rotator_for(&exit.name) else {
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: "нет rotator для выхода (проверьте ssh-доступ)".into(),
            });
            continue;
        };
        // Следующий шаг — первый доступный, которого ещё не делали в этом цикле.
        let done = entry.steps_done.clone();
        let available = rotator.available();
        let Some(step) = available.into_iter().find(|s| !done.contains(s)) else {
            entry.state = RecoverState::Quarantine;
            entry.since = now;
            entry.quarantine_until = Some(now + QUARANTINE_SERVER_DOWN.as_secs());
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: "лестница исчерпана — карантин".into(),
            });
            notify(&format!(
                "recover: {} — все шаги ротации испробованы, карантин",
                exit.name
            ));
            continue;
        };
        if step == LadderStep::Quarantine {
            entry.state = RecoverState::Quarantine;
            entry.since = now;
            entry.quarantine_until = Some(now + QUARANTINE_SERVER_DOWN.as_secs());
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: "лестница исчерпана — карантин".into(),
            });
            continue;
        }
        if dry_run {
            out.actions.push(Action {
                exit: exit.name.clone(),
                summary: format!("dry-run: следующий шаг {}", step.name()),
            });
            continue;
        }
        match rotator.apply_step(step) {
            Ok(info) => {
                entry.steps_today += 1;
                entry.steps_done.push(step);
                entry.last_step_at = Some(now);
                entry.last_diag = Some(format!(
                    "protocol-block: шаг {} выполнен, ждём пробу",
                    step.name()
                ));
                // Применяем новые реквизиты к state RU и перерендериваем (петля).
                let mut patched = state.clone();
                if let Some(exit_to_fix) = patched.exits.iter_mut().find(|e| e.name == exit.name) {
                    if let (Some(sni), Some(r)) = (&info.reality_sni, &mut exit_to_fix.reality) {
                        r.server_name = sni.clone();
                    }
                    if let (Some(pbk), Some(r)) = (&info.reality_pbk, &mut exit_to_fix.reality) {
                        r.public_key = pbk.clone();
                    }
                    if let (Some(sid), Some(r)) = (&info.reality_sid, &mut exit_to_fix.reality) {
                        r.short_id = sid.clone();
                    }
                    if let (Some(path), Some(x)) = (&info.xhttp_path, &mut exit_to_fix.xhttp) {
                        x.path = path.clone();
                    }
                }
                if let Err(e) = persist(&mut patched) {
                    out.actions.push(Action {
                        exit: exit.name.clone(),
                        summary: format!(
                            "шаг {} выполнен, но state/render не удалось: {e}",
                            step.name()
                        ),
                    });
                } else {
                    out.actions.push(Action {
                        exit: exit.name.clone(),
                        summary: format!("шаг {} выполнен: {}", step.name(), info.log),
                    });
                }
                notify(&format!(
                    "recover: {}: выполнен шаг {} ({})",
                    exit.name,
                    step.name(),
                    info.log
                ));
            }
            Err(e) => {
                entry.last_diag = Some(format!("protocol-block ошибка шага {}: {e}", step.name()));
                out.actions.push(Action {
                    exit: exit.name.clone(),
                    summary: format!("шаг {} не выполнен: {e}", step.name()),
                });
            }
        }
    }
    out
}

/// Отправка Telegram-уведомления через первый живой SOCKS-выход (или прямиком,
/// если API доступен). Ошибки не фатальны: возвращаем Err для журнала.
pub fn send_telegram(
    runner: &dyn CommandRunner,
    cfg: &NotifyConfig,
    socks_port: Option<u16>,
    text: &str,
) -> Result<(), String> {
    let url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
    let proxy = socks_port.map(|port| format!("socks5h://127.0.0.1:{port}"));
    let body = format!("chat_id={}&text={}", cfg.chat_id, text);
    let mut args: Vec<&str> = vec!["-s", "-m", "8"];
    if let Some(proxy) = &proxy {
        args.extend(["--proxy", proxy]);
    }
    args.extend(["-X", "POST", "-d", &body, &url]);
    let out = runner.run("curl", &args).map_err(|e| e.to_string())?;
    if out.code == 0 {
        Ok(())
    } else {
        Err(format!("telegram: код {}", out.code))
    }
}

/// Путь файла паузы рядом с recover.json.
pub fn pause_path(state_path: &Path) -> PathBuf {
    state_path
        .parent()
        .unwrap_or(Path::new("."))
        .join("recover.pause")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signals(
        data: bool,
        handshake: bool,
        ssh: bool,
        abroad: Option<bool>,
        local: bool,
    ) -> ExitSignals {
        ExitSignals {
            any_data_ok: data,
            any_handshake_ok: handshake,
            awg_handshake: false,
            ssh_ok: ssh,
            reachable_from_abroad: abroad,
            local_net: local,
        }
    }

    #[test]
    fn classify_scenarios() {
        assert_eq!(
            classify(&signals(true, true, true, None, true)),
            Diagnosis::Ok
        );
        assert_eq!(
            classify(&signals(false, false, false, None, false)),
            Diagnosis::NetworkDown
        );
        assert_eq!(
            classify(&signals(false, true, true, None, true)),
            Diagnosis::ProtocolBlock
        );
        assert_eq!(
            classify(&signals(false, false, false, Some(true), true)),
            Diagnosis::IpBan
        );
        assert_eq!(
            classify(&signals(false, false, false, Some(false), true)),
            Diagnosis::ServerDown
        );
        assert_eq!(
            classify(&signals(false, false, true, Some(true), true)),
            Diagnosis::IpBan
        );
    }

    #[test]
    fn recover_file_roundtrip_and_defaults() {
        let dir = std::env::temp_dir().join(format!("vc-recover-{}", rand_u32()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("recover.json");
        let mut file = RecoverFile::default();
        let entry = file.entry("se", 100);
        entry.state = RecoverState::Quarantine;
        entry.quarantine_until = Some(200);
        file.save(&path).unwrap();
        let loaded = RecoverFile::load(&path).unwrap();
        assert_eq!(loaded, file);
        // отсутствие файла — не ошибка
        assert_eq!(
            RecoverFile::load(&dir.join("nope.json")).unwrap(),
            RecoverFile::default()
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    struct MockDiag(ExitSignals);
    impl Diagnost for MockDiag {
        fn signals(&mut self, _exit: &str, _ports: &[(PathKind, u16)]) -> ExitSignals {
            self.0.clone()
        }
    }

    struct MockRotator {
        steps: Vec<LadderStep>,
        applied: std::rc::Rc<std::cell::RefCell<Vec<LadderStep>>>,
    }
    impl Rotator for MockRotator {
        fn available(&mut self) -> Vec<LadderStep> {
            self.steps.clone()
        }
        fn apply_step(&mut self, step: LadderStep) -> Result<RotationInfo, String> {
            self.applied.borrow_mut().push(step);
            Ok(RotationInfo {
                log: format!("mock:{}", step.name()),
                ..Default::default()
            })
        }
    }

    fn one_exit_state() -> State {
        serde_json::from_str(&sample_state_json()).unwrap()
    }

    fn sample_state_json() -> String {
        // минимальное состояние с одним выходом (reality+xhttp)
        serde_json::json!({
            "entrance": {"domain":"vpn.example.org","reality":{"private_key":"k","short_ids":["a"],"dest":"127.0.0.1:8443"}},
            "users": [],
            "exits": [{"name":"se","fwmark":256,"force":"reality",
                "reality":{"address":"se.example.net","port":443,"uuid":"u","server_name":"www.google.com","public_key":"p","short_id":"s","fingerprint":"chrome"},
                "xhttp":{"address":"se.example.net","port":443,"uuid":"u2","server_name":"cdn.example.com","path":"/x","mode":"auto","host":"cdn.example.com","fingerprint":""}}],
            "pins": [], "custom_direct": [], "custom_blocked": [],
            "probes": {"interval":"30s","sampling":5,"timeout":"10s"},
            "default_route": "balancer"
        })
        .to_string()
    }

    #[test]
    fn healthy_exit_untouched() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(true, true, true, None, true));
        let applied = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![LadderStep::RealitySni, LadderStep::Quarantine],
                applied: applied.clone(),
            }))
        };
        let out = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            now_secs(),
        );
        assert!(applied.borrow().is_empty());
        assert_eq!(file.exits["se"].state, RecoverState::Healthy);
        assert!(matches!(out.diagnoses["se"], Diagnosis::Ok));
    }

    #[test]
    fn ladder_sequence_backoff_and_daily_limit() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(false, true, true, None, true)); // ProtocolBlock
        let applied = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![
                    LadderStep::RealitySni,
                    LadderStep::XhttpPath,
                    LadderStep::RealityRekey,
                    LadderStep::Quarantine,
                ],
                applied: applied.clone(),
            }))
        };
        let cfg = RecoverConfig {
            step_backoff: Duration::from_secs(900),
            max_steps_per_day: 2,
            degraded_threshold: 2,
        };
        let t0 = 1_000_000u64;
        // цикл 1: только наблюдаем
        let _ = cycle(
            &state,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0,
        );
        assert!(applied.borrow().is_empty());
        // цикл 2: первый шаг (L1)
        cycle(
            &state,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 60,
        );
        assert_eq!(*applied.borrow(), vec![LadderStep::RealitySni]);
        // сразу после шага — backoff блокирует L2
        cycle(
            &state,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 120,
        );
        assert_eq!(applied.borrow().len(), 1);
        // после backoff — L2
        cycle(
            &state,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 60 + 901,
        );
        assert_eq!(applied.borrow().len(), 2);
        assert_eq!(file.exits["se"].steps_today, 2);
        // лимит суток: следующий цикл — карантин, L3 не трогаем
        cycle(
            &state,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 60 + 2 * 902,
        );
        assert_eq!(file.exits["se"].state, RecoverState::Quarantine);
        assert_eq!(applied.borrow().len(), 2);
    }

    #[test]
    fn success_step_patches_state_and_persists() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(false, true, true, None, true));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            struct Patcher;
            impl Rotator for Patcher {
                fn available(&mut self) -> Vec<LadderStep> {
                    vec![LadderStep::RealitySni, LadderStep::Quarantine]
                }
                fn apply_step(&mut self, _step: LadderStep) -> Result<RotationInfo, String> {
                    Ok(RotationInfo {
                        log: "sni".into(),
                        reality_sni: Some("www.microsoft.com".to_string()),
                        ..Default::default()
                    })
                }
            }
            Some(Box::new(Patcher))
        };
        let mut persisted: Option<State> = None;
        let t0 = 3_000_000u64;
        let _ = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |s| {
                persisted = Some(s.clone());
                Ok(())
            },
            &mut |_| {},
            false,
            t0,
        );
        let out = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |s| {
                persisted = Some(s.clone());
                Ok(())
            },
            &mut |_| {},
            false,
            t0 + 60,
        );
        let patched = persisted.expect("persist вызван после шага");
        assert_eq!(
            patched.exits[0].reality.as_ref().unwrap().server_name,
            "www.microsoft.com"
        );
        assert_eq!(file.exits["se"].steps_done, vec![LadderStep::RealitySni]);
        // following cycle: next step != RealitySni (уже сделан)
        assert!(out
            .actions
            .iter()
            .any(|a| a.summary.contains("reality-sni")));
    }

    #[test]
    fn persist_failure_does_not_lose_step_log() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(false, true, true, None, true));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![LadderStep::RealitySni],
                applied: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
            }))
        };
        let t0 = 4_000_000u64;
        let _ = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0,
        );
        let out = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Err("render упал".into()),
            &mut |_| {},
            false,
            t0 + 60,
        );
        assert!(out
            .actions
            .iter()
            .any(|a| a.summary.contains("state/render не удалось")));
        assert_eq!(file.exits["se"].steps_today, 1);
    }

    #[test]
    fn update_body_is_full_inbound_with_patched_stream() {
        let row = serde_json::json!({
            "id": 7, "up": "", "port": 10090, "protocol": "vless",
            "listen": "127.0.0.1", "tag": "chain-reality", "remark": "vpn-chain-reality",
            "enable": true, "expiry": 0, "clientIps": [],
            "settings": "{\"clients\":[{\"email\":\"chain-ru\"}]}",
            "sniffing": {"enabled": true},
            "streamSettings": "{\"network\":\"tcp\"}",
            "shouldProxy": null, "overridePort": null
        });
        let stream = serde_json::json!({"network":"tcp","security":"reality","realitySettings":{"serverNames":["www.microsoft.com"]}});
        let body = build_update_body(&row, &stream);
        assert_eq!(body["port"], 10090);
        assert_eq!(body["id"], 7);
        assert_eq!(body["enable"], true);
        assert!(body["settings"].is_string(), "settings строкой");
        assert!(
            body["sniffing"].is_string(),
            "sniffing сериализуется из объекта"
        );
        assert!(body["streamSettings"]
            .as_str()
            .unwrap()
            .contains("www.microsoft.com"));
        assert!(
            body.get("shouldProxy").is_none(),
            "производные/null поля не передаём"
        );
    }

    #[test]
    fn mass_degradation_blocks_ladder_but_single_exit_rotates() {
        // два выхода: оба protocol-block — шагов нет; один ok — у плохого шаг есть
        let mut st = one_exit_state();
        use crate::state::Exit;
        st.exits.push(Exit {
            name: "fr".to_string(),
            fwmark: 0x300,
            force: crate::state::ForceMode::Reality,
            reality: Some(st.exits[0].reality.clone().unwrap()),
            xhttp: None,
            awg: None,
            path_order: None,
        });
        st.pins = vec![];
        let applied = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![LadderStep::RealitySni, LadderStep::Quarantine],
                applied: applied.clone(),
            }))
        };
        let mut file = RecoverFile::default();
        let cfg = RecoverConfig::default();
        let t0 = 9_000_000u64;
        // оба плохие (2 цикла)
        for i in 0..2u64 {
            let mut diag = MapDiag {
                bad: vec!["se".into(), "fr".into()],
                local: true,
            };
            let out = cycle(
                &st,
                &mut file,
                &cfg,
                &mut diag,
                &mut rotator_for,
                &mut |_| Ok(()),
                &mut |_| {},
                false,
                t0 + i * 60,
            );
            // событие о масс-деградации — одно на эпизод (без спама)
            let announced = out
                .actions
                .iter()
                .any(|a| a.summary.contains("деград канала RU"));
            assert_eq!(announced, i == 0);
        }
        assert!(
            applied.borrow().is_empty(),
            "при массовой деградации ротации нет"
        );
        assert_eq!(file.exits["se"].state, RecoverState::Degraded);
        // второй вышел в норму — первому разрешаем шаг (цикл наблюдения + цикл шага)
        let mut diag = MapDiag {
            bad: vec!["se".into()],
            local: true,
        };
        let o1 = cycle(
            &st,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 120,
        );
        let o2 = cycle(
            &st,
            &mut file,
            &cfg,
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            t0 + 180,
        );
        assert_eq!(
            *applied.borrow(),
            vec![LadderStep::RealitySni],
            "o1={o1:?} o2={o2:?} file={file:?}"
        );
    }

    /// Диаг: выходы из `bad` — protocol-block, остальные — Ok.
    #[derive(Clone)]
    struct MapDiag {
        bad: Vec<String>,
        local: bool,
    }
    impl Diagnost for MapDiag {
        fn signals(&mut self, exit: &str, _ports: &[(PathKind, u16)]) -> ExitSignals {
            if self.bad.iter().any(|b| b == exit) {
                ExitSignals {
                    any_data_ok: false,
                    any_handshake_ok: true,
                    ssh_ok: true,
                    reachable_from_abroad: None,
                    local_net: self.local,
                    ..Default::default()
                }
            } else {
                ExitSignals {
                    any_data_ok: true,
                    any_handshake_ok: true,
                    ssh_ok: true,
                    local_net: self.local,
                    ..Default::default()
                }
            }
        }
    }

    #[test]
    fn telegram_notify_uses_socks_and_reports_errors() {
        #[derive(Default)]
        struct RecRunner {
            code: i32,
        }
        impl CommandRunner for RecRunner {
            fn spawn(&self, _program: &str, _args: &[&str]) -> Result<(), String> {
                unimplemented!()
            }
            fn spawn_with_env(
                &self,
                _program: &str,
                _args: &[&str],
                _env: &[(&str, &str)],
            ) -> Result<(), String> {
                unimplemented!()
            }
            fn run(
                &self,
                program: &str,
                args: &[&str],
            ) -> Result<crate::awg_apply::CommandOutput, String> {
                assert_eq!(program, "curl");
                let joined = args.join(" ");
                assert!(joined.contains("--proxy socks5h://127.0.0.1:10800"));
                assert!(joined.contains("chat_id=42"));
                Ok(crate::awg_apply::CommandOutput {
                    code: self.code,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
        let cfg = NotifyConfig {
            bot_token: "t".into(),
            chat_id: "42".into(),
        };
        send_telegram(&RecRunner::default(), &cfg, Some(10800), "привет").unwrap();
        assert!(send_telegram(&RecRunner { code: 7 }, &cfg, Some(10800), "x").is_err());
    }

    #[test]
    fn ip_ban_quarantines_without_rotation() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(false, false, false, Some(true), true));
        let applied = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![LadderStep::RealitySni],
                applied: applied.clone(),
            }))
        };
        let out = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            false,
            now_secs(),
        );
        assert!(applied.borrow().is_empty(), "на забаненном IP ротации нет");
        assert_eq!(file.exits["se"].state, RecoverState::Quarantine);
        assert!(out.actions.iter().any(|a| a.summary.contains("карантин")));
    }

    #[test]
    fn dry_run_plans_without_actions() {
        let state = one_exit_state();
        let mut file = RecoverFile::default();
        let mut diag = MockDiag(signals(false, true, true, None, true));
        let applied = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut rotator_for = |_: &str| -> Option<Box<dyn Rotator>> {
            Some(Box::new(MockRotator {
                steps: vec![LadderStep::RealitySni],
                applied: applied.clone(),
            }))
        };
        let t0 = 2_000_000u64;
        let _ = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            true,
            t0,
        );
        let out = cycle(
            &state,
            &mut file,
            &RecoverConfig::default(),
            &mut diag,
            &mut rotator_for,
            &mut |_| Ok(()),
            &mut |_| {},
            true,
            t0 + 60,
        );
        assert!(applied.borrow().is_empty());
        assert!(out.actions.iter().any(|a| a.summary.contains("dry-run")));
        assert_eq!(file.exits["se"].steps_today, 0);
    }

    #[test]
    fn url_helper_parses_default_port() {
        assert_eq!(
            url_host_port_path("http://speed.cloudflare.com/__down?bytes=512").unwrap(),
            (
                "speed.cloudflare.com".into(),
                80,
                "/__down?bytes=512".into()
            )
        );
    }
}
