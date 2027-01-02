//! Сборка снимка для панели: состояние + снимок контроллера + API xray.
//!
//! Панель — только читатель: никаких активных проб (design D2). Факты берутся
//! из `state.json`, снимка `vpn-chain fallback` и локальных вызовов `xray api`
//! на loopback. Форматы ответов проверены на pinned v26.11.9:
//!
//! * `api bi -json <balancer>` → `{"balancer":{"override":{"target":…},
//!   "principleTarget":{"tag":[…]} }}`; без override объект `override` пуст.
//! * `api statsquery -pattern outbound>>>` → `{"stat":[{"name":…,"value":…}]}`;
//!   у счётчиков без трафика ключ `value` отсутствует.
//! * `api statsonlineiplist -all -include-traffic` →
//!   `{"users":[{"email":…,"ips":[{"ip":…,"last_seen":…}],"traffic":{…}}]}`;
//!   когда онлайн никого — `{}`.
//! * `api statssys` → плоский объект с `Uptime`, `NumGoroutine` и т.п.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::awg_apply::{CommandRunner, SystemCommandRunner};
use crate::fallback::{read_snapshot, EventRecord, Snapshot};
use crate::render::{ProbePath, GLOBAL_BALANCER_TAG};
use crate::state::{ForceMode, Panel, PathKind, State};

/// Таймаут вызова `xray api`, сек.
const API_TIMEOUT: &str = "3";
/// Таймаут `xray api adrules`: замена routing на ~33 правилах идёт ~3.4 с на
/// слабом входе (пересборка matcher'ов и балансировщиков). С дефолтными 3 с
/// клиент получает DeadlineExceeded, хотя xray успевает применить правила уже
/// после таймаута — тогда панель считает замену неудачной, а routing в xray
/// фактически новый (проверено на v26.11.9).
const ADRULES_TIMEOUT: &str = "20";

/// Порт вызова `xray api …` (мок в тестах).
pub trait XrayApi {
    /// Выполнить `xray api <args…> --server <addr>`; вернуть stdout.
    fn api(&mut self, args: &[&str]) -> Result<String, String>;
}

/// Реализация через системный бинарь xray (runner — параметр для тестов).
pub struct XrayCliApi<R: CommandRunner = SystemCommandRunner> {
    pub runner: R,
    pub xray_bin: PathBuf,
    pub server: String,
}

impl<R: CommandRunner> XrayApi for XrayCliApi<R> {
    fn api(&mut self, args: &[&str]) -> Result<String, String> {
        let bin = self.xray_bin.display().to_string();
        // Флаги идут ДО позиционных аргументов: парсер флагов Go останавливается
        // на первом не-флаге, и `--server` после тега молча игнорировался бы
        // (dial на 127.0.0.1:8080). Проверено на pinned v26.11.9.
        let sub = args
            .first()
            .ok_or_else(|| "xray api: пустой вызов".to_string())?;
        let timeout = if *sub == "adrules" {
            ADRULES_TIMEOUT
        } else {
            API_TIMEOUT
        };
        let mut argv: Vec<String> = vec![
            "api".to_string(),
            sub.to_string(),
            "--server".to_string(),
            self.server.clone(),
            "-t".into(),
            timeout.into(),
        ];
        argv.extend(args[1..].iter().map(|a| a.to_string()));
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        // refs[0] — «api»: срез был бы ошибкой (xray принял бы `xray bi`)
        let out = self
            .runner
            .run(&bin, &refs)
            .map_err(|e| format!("запуск xray: {e}"))?;
        if out.success() {
            Ok(out.stdout)
        } else {
            let detail = if out.stderr.trim().is_empty() {
                out.stdout.trim()
            } else {
                out.stderr.trim()
            };
            Err(format!(
                "xray api {}: код {} ({})",
                args.join(" "),
                out.code,
                truncate(detail, 200)
            ))
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// Факт по балансировщику из `xray api bi`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BalancerFact {
    pub tag: String,
    /// Фактический override xray (None — не выставлен).
    pub override_tag: Option<String>,
    /// Селектор (кандидаты) из применённого конфига.
    pub selector: Vec<String>,
}

/// Онлайн-пользователь из `xray api statsonlineiplist -all`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OnlineUser {
    pub label: String,
    /// (source IP, метка последнего seen, мс)
    pub ips: Vec<(String, u64)>,
    pub uplink: u64,
    pub downlink: u64,
}

/// Строка «канал» на экране: путь выхода со статусами проб и фактом xray.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChannelRow {
    pub exit: String,
    pub kind: PathKind,
    pub tag: String,
    /// Путь жив по пробам контроллера.
    pub alive: bool,
    pub ok_streak: u32,
    pub fail_streak: u32,
    pub last_probe_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_probe_at_ms: Option<u64>,
    /// Разрешён ли путь (force не противоречит).
    pub candidate: bool,
    /// Выбрал ли путь контроллер (намерение).
    pub selected: bool,
    /// Идёт ли через него трафик фактически (override xray).
    pub active_in_xray: bool,
    /// Этот путь закреплён force.
    pub forced: bool,
    pub up: u64,
    pub down: u64,
    /// Есть ли данные проб по этому пути (нет снимка → статус неизвестен).
    pub probed: bool,
}

/// Выход (или глобальный балансировщик) целиком.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitRow {
    pub balancer: String,
    /// None для глобального `bal-auto`.
    pub exit: Option<String>,
    pub force: ForceMode,
    /// Пути в порядке очереди (сверху вниз).
    pub channels: Vec<ChannelRow>,
    /// Намерение контроллера.
    pub selection: Option<String>,
    /// Фактический override xray.
    pub xray_override: Option<String>,
    /// Число строгих пинов на выход.
    pub pins: usize,
    /// Предупреждения (расхождение намерения и факта, устаревание снимка).
    pub warnings: Vec<String>,
}

impl ExitRow {
    /// Различаются ли намерение и факт (после рестарта xray override теряется).
    pub fn diverged(&self) -> bool {
        self.selection != self.xray_override
    }
}

/// Состояние access-лога как источника списка подключений.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AccessLogFacts {
    pub path: PathBuf,
    pub exists: bool,
    pub size_bytes: u64,
    pub enabled: bool,
}

/// Полный снимок для рендера страницы.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PanelStatus {
    pub generated_at_ms: u64,
    /// Ресурсы сервера из `/proc` (m11): None — файлов нет (не Linux) или
    /// не разобрались; чипы в сводке тогда не показываются.
    #[serde(default)]
    pub sys: Option<SysInfo>,
    /// Смещение локальной зоны (сек) — для человекочитаемых меток времени.
    pub local_offset_secs: i64,
    pub exits: Vec<ExitRow>,
    pub global: Option<ExitRow>,
    /// События переключений (новые впереди).
    pub events: Vec<EventRecord>,
    /// Возраст снимка контроллера, сек (None — снимка нет).
    pub snapshot_age_secs: Option<u64>,
    pub snapshot_error: Option<String>,
    pub access: AccessLogFacts,
    pub online: Vec<OnlineUser>,
    pub xray_uptime_secs: Option<u64>,
    pub xray_reachable: bool,
    /// Ошибки отдельных вызовов API (не фатальные).
    pub api_errors: Vec<String>,
    pub panel: Panel,
    /// Строгие пины из состояния (вкладка «Пины»: список и удаление).
    #[serde(default)]
    pub pins: Vec<crate::state::Pin>,
    /// Учётки из состояния: id → имя. Имя выбирает оператор, оно не секретно —
    /// по нему и подписываем пользователя в списке подключений.
    #[serde(default)]
    pub users: Vec<UserLabel>,
}

/// Имя учётки для подписи подключений (UUID по-прежнему не показываем целиком).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserLabel {
    pub id: u64,
    pub name: String,
}

impl PanelStatus {
    /// Минимальный снимок для тестов HTTP- и кэш-логики.
    #[cfg(test)]
    pub(crate) fn empty_for_test() -> Self {
        Self {
            generated_at_ms: 0,
            sys: None,
            local_offset_secs: 0,
            exits: Vec::new(),
            global: None,
            events: Vec::new(),
            snapshot_age_secs: None,
            snapshot_error: None,
            access: AccessLogFacts {
                path: PathBuf::from("/var/log/vpn-chain/access.log"),
                exists: false,
                size_bytes: 0,
                enabled: true,
            },
            online: Vec::new(),
            xray_uptime_secs: None,
            xray_reachable: false,
            api_errors: Vec::new(),
            panel: Panel::default(),
            pins: Vec::new(),
            users: Vec::new(),
        }
    }

    /// Снимок контроллера устарел (или его нет) — статусы путей недостоверны.
    pub fn snapshot_stale(&self) -> bool {
        match self.snapshot_age_secs {
            Some(age) => age > self.panel.stale_after_secs,
            None => true,
        }
    }
}

/// Теги балансировщиков из состояния: по выходу + глобальный.
pub fn balancer_tags(state: &State) -> Vec<(String, Option<String>)> {
    let mut out: Vec<(String, Option<String>)> = state
        .exits
        .iter()
        .map(|e| (format!("bal-{}", e.name), Some(e.name.clone())))
        .collect();
    out.push((GLOBAL_BALANCER_TAG.to_string(), None));
    out
}

/// Собрать снимок для панели.
/// Ресурсы входа: память/swap в кКиБ, loadavg в тисячных, число ядер
/// (`/proc/meminfo`, `/proc/loadavg`, `/proc/cpuinfo` — только локальное
/// чтение, никаких проб).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SysInfo {
    pub mem_total_kb: u64,
    pub mem_avail_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    /// loadavg 1/5/15 мин, тысячными долями (Eq без float).
    pub load_milli: [u32; 3],
    pub cores: u32,
}

impl SysInfo {
    #[must_use]
    pub fn mem_used_kb(&self) -> u64 {
        self.mem_total_kb.saturating_sub(self.mem_avail_kb)
    }

    #[must_use]
    pub fn swap_used_kb(&self) -> u64 {
        self.swap_total_kb.saturating_sub(self.swap_free_kb)
    }

    /// Нагрузка за 1 минуту на одно ядро.
    #[must_use]
    pub fn load_per_core(&self) -> f64 {
        f64::from(self.load_milli[0]) / 1000.0 / f64::from(self.cores.max(1))
    }

    /// Свободно меньше 10% памяти — тревожно (na RU мало RAM).
    #[must_use]
    pub fn mem_critical(&self) -> bool {
        self.mem_total_kb > 0 && self.mem_avail_kb * 10 < self.mem_total_kb
    }

    /// Заполнено больше половины swap — тревожно.
    #[must_use]
    pub fn swap_critical(&self) -> bool {
        self.swap_total_kb > 0 && self.swap_used_kb() * 2 > self.swap_total_kb
    }

    /// Процессу входа тяжело: load на ядро выше единицы.
    #[must_use]
    pub fn load_critical(&self) -> bool {
        self.load_per_core() > 1.0
    }
}

/// Разбор `/proc/meminfo`: (MemTotal, MemAvailable, SwapTotal, SwapFree) в кКиБ.
/// MemAvailable нет на древних ядрах — None (блок не показываем).
#[must_use]
pub fn parse_meminfo(text: &str) -> Option<(u64, u64, u64, u64)> {
    let mut total = None;
    let mut avail = None;
    let mut swap_total = None;
    let mut swap_free = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(kb) = value
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        match key.trim() {
            "MemTotal" => total = Some(kb),
            "MemAvailable" => avail = Some(kb),
            "SwapTotal" => swap_total = Some(kb),
            "SwapFree" => swap_free = Some(kb),
            _ => {}
        }
    }
    Some((total?, avail?, swap_total?, swap_free?))
}

/// Разбор `/proc/loadavg`: три значения тысячными долями.
#[must_use]
pub fn parse_loadavg(text: &str) -> Option<[u32; 3]> {
    let mut out = [0u32; 3];
    for (slot, token) in out.iter_mut().zip(text.split_whitespace().take(3)) {
        let secs: f64 = token.parse().ok()?;
        if !secs.is_finite() || secs < 0.0 || secs > f64::from(u32::MAX) / 1000.0 {
            return None;
        }
        *slot = (secs * 1000.0).round() as u32;
    }
    Some(out)
}

/// Число процессоров в `/proc/cpuinfo` (строки `processor\t: N`).
#[must_use]
pub fn count_cores(cpuinfo: &str) -> u32 {
    u32::try_from(
        cpuinfo
            .lines()
            .filter(|line| line.trim_start().starts_with("processor"))
            .count(),
    )
    .unwrap_or(1)
    .max(1)
}

/// Чтение ресурсов с живого `/proc` (путь параметризован для тестов).
#[must_use]
pub fn read_sys(proc_root: &Path) -> Option<SysInfo> {
    let (mem_total_kb, mem_avail_kb, swap_total_kb, swap_free_kb) =
        parse_meminfo(&std::fs::read_to_string(proc_root.join("meminfo")).ok()?)?;
    let load_milli = parse_loadavg(&std::fs::read_to_string(proc_root.join("loadavg")).ok()?)?;
    let cores = std::fs::read_to_string(proc_root.join("cpuinfo"))
        .map(|text| count_cores(&text))
        .unwrap_or(1);
    Some(SysInfo {
        mem_total_kb,
        mem_avail_kb,
        swap_total_kb,
        swap_free_kb,
        load_milli,
        cores,
    })
}

pub fn collect(
    state: &State,
    api: &mut dyn XrayApi,
    now_ms: u64,
    local_offset_secs: i64,
) -> PanelStatus {
    let panel = state.panel.clone();
    let mut api_errors = Vec::new();

    // 1. Снимок контроллера перебора (иногда недоступен — не фатально).
    let snapshot: Option<Snapshot> = match read_snapshot(&panel.fallback_status_path) {
        Ok(snapshot) => Some(snapshot),
        Err(error) => {
            api_errors.push(format!("снимок контроллера: {error}"));
            None
        }
    };
    let snapshot_age_secs = snapshot
        .as_ref()
        .map(|s| now_ms.saturating_sub(s.ts_ms) / 1000);
    let stale = snapshot_age_secs.is_some_and(|age| age > panel.stale_after_secs);

    // 2. Факты xray.
    let mut balancers: BTreeMap<String, BalancerFact> = BTreeMap::new();
    for (tag, _) in balancer_tags(state) {
        match api.api(&["bi", "-json", &tag]) {
            Ok(body) => {
                if let Some(fact) = parse_balancer(&body, &tag) {
                    balancers.insert(tag, fact);
                } else {
                    api_errors.push(format!("api bi {tag}: неразобранный ответ"));
                }
            }
            Err(error) => api_errors.push(error),
        }
    }
    let traffic = match api.api(&["statsquery", "-pattern", "outbound>>>"]) {
        Ok(body) => parse_traffic(&body),
        Err(error) => {
            api_errors.push(error);
            BTreeMap::new()
        }
    };
    let online = match api.api(&["statsonlineiplist", "-all", "-include-traffic"]) {
        Ok(body) => parse_online(&body),
        Err(error) => {
            api_errors.push(error);
            Vec::new()
        }
    };
    let xray_uptime_secs = api
        .api(&["statssys"])
        .ok()
        .and_then(|body| serde_json::from_str::<Value>(&body).ok())
        .and_then(|value| number(&value, &["Uptime"]).map(|n| n as u64));
    let xray_reachable = !balancers.is_empty() || xray_uptime_secs.is_some();

    // 3. Строки каналов.
    let plan: Vec<ProbePath> = crate::render::probe_plan(state).unwrap_or_default();
    let mut warning_common = Vec::new();
    if snapshot.is_none() {
        warning_common.push("нет снимка контроллера: служба fallback не пишет статус".to_string());
    } else if stale {
        warning_common.push(format!(
            "снимок контроллера устарел ({} с)",
            snapshot_age_secs.unwrap_or(0)
        ));
    }

    let mut exits = Vec::new();
    for (tag, exit_name) in balancer_tags(state) {
        let Some(name) = exit_name else { continue };
        let Some(exit) = state.exits.iter().find(|e| e.name == name) else {
            continue;
        };
        let snap_exit = snapshot
            .as_ref()
            .and_then(|s| s.exits.iter().find(|e| e.balancer == tag).cloned());
        let fact = balancers.get(&tag);
        let selection = snap_exit.as_ref().and_then(|e| e.selection.clone());
        let channels: Vec<ChannelRow> = plan
            .iter()
            .filter(|p| p.exit == name)
            .map(|p| {
                let snap = snap_exit
                    .as_ref()
                    .and_then(|e| e.paths.iter().find(|x| x.tag == p.tag).cloned());
                channel_row(snap.as_ref(), p, exit.force, &selection, fact, &traffic)
            })
            .collect();
        let mut warnings = warning_common.clone();
        if let Some(fact) = fact {
            if selection.is_some() && selection != fact.override_tag {
                warnings.push(format!(
                    "намерение контроллера ({}) ≠ override xray ({})",
                    selection.clone().unwrap_or_else(|| "нет".into()),
                    fact.override_tag.clone().unwrap_or_else(|| "нет".into())
                ));
            }
        }
        exits.push(ExitRow {
            balancer: tag,
            exit: Some(name.clone()),
            force: exit.force,
            channels,
            selection,
            xray_override: fact.and_then(|f| f.override_tag.clone()),
            pins: state.pins.iter().filter(|p| p.exit == name).count(),
            warnings,
        });
    }

    let global_tag = GLOBAL_BALANCER_TAG.to_string();
    let global = if plan.is_empty() {
        None
    } else {
        let snap = snapshot.as_ref().map(|s| s.global.clone());
        let fact = balancers.get(&global_tag);
        let selection = snap.as_ref().and_then(|s| s.selection.clone());
        let channels = plan
            .iter()
            .map(|p| {
                let force = state
                    .exits
                    .iter()
                    .find(|e| e.name == p.exit)
                    .map(|e| e.force)
                    .unwrap_or(ForceMode::Auto);
                let snap_path = snap
                    .as_ref()
                    .and_then(|s| s.paths.iter().find(|x| x.tag == p.tag).cloned());
                channel_row(snap_path.as_ref(), p, force, &selection, fact, &traffic)
            })
            .collect();
        let mut warnings = warning_common.clone();
        if let Some(fact) = fact {
            if selection.is_some() && selection != fact.override_tag {
                warnings.push("расхождение bal-auto: намерение ≠ override xray".to_string());
            }
        }
        Some(ExitRow {
            balancer: global_tag,
            exit: None,
            force: ForceMode::Auto,
            channels,
            selection,
            xray_override: fact.and_then(|f| f.override_tag.clone()),
            pins: 0,
            warnings,
        })
    };

    let access_path = panel.access_log.path.clone();
    let access = AccessLogFacts {
        exists: access_path.exists(),
        size_bytes: std::fs::metadata(&access_path)
            .map(|m| m.len())
            .unwrap_or(0),
        enabled: panel.access_log.enabled,
        path: access_path,
    };

    PanelStatus {
        generated_at_ms: now_ms,
        // ресурсы входа: только локальное чтение /proc (m11)
        sys: read_sys(Path::new("/proc")),
        local_offset_secs,
        exits,
        global,
        events: snapshot
            .as_ref()
            .map(|s| s.events.iter().rev().cloned().collect())
            .unwrap_or_default(),
        snapshot_age_secs,
        snapshot_error: if snapshot.is_some() {
            None
        } else {
            api_errors.first().cloned()
        },
        access,
        online,
        xray_uptime_secs,
        xray_reachable,
        api_errors,
        panel,
        pins: state.pins.clone(),
        users: state
            .users
            .iter()
            .map(|user| UserLabel {
                id: user.id,
                name: user.name.clone(),
            })
            .collect(),
    }
}

/// Одна строка канала: статус проб + намерение + факт xray + счётчики.
fn channel_row(
    snap: Option<&crate::fallback::PathSnapshot>,
    path: &ProbePath,
    force: ForceMode,
    selection: &Option<String>,
    fact: Option<&BalancerFact>,
    traffic: &BTreeMap<String, (u64, u64)>,
) -> ChannelRow {
    let forced = forced_matches(force, path.kind);
    let (up, down) = traffic.get(&path.tag).copied().unwrap_or((0, 0));
    ChannelRow {
        exit: path.exit.clone(),
        kind: path.kind,
        tag: path.tag.clone(),
        alive: snap.map(|s| s.alive).unwrap_or(true),
        ok_streak: snap.map(|s| s.ok_streak).unwrap_or(0),
        fail_streak: snap.map(|s| s.fail_streak).unwrap_or(0),
        last_probe_ms: snap.and_then(|s| s.last_probe_ms),
        last_error: snap.and_then(|s| s.last_error.clone()),
        last_probe_at_ms: snap.and_then(|s| s.last_probe_at_ms),
        candidate: snap
            .map(|s| s.allowed)
            .unwrap_or(forced || force == ForceMode::Auto),
        selected: selection.as_deref() == Some(path.tag.as_str()),
        active_in_xray: fact.is_some_and(|f| f.override_tag.as_deref() == Some(path.tag.as_str())),
        forced,
        up,
        down,
        probed: snap.is_some(),
    }
}

/// Совпадает ли force с видом пути.
fn forced_matches(force: ForceMode, kind: PathKind) -> bool {
    matches!(
        (force, kind),
        (ForceMode::Reality, PathKind::Reality)
            | (ForceMode::Xhttp, PathKind::Xhttp)
            | (ForceMode::Awg, PathKind::Awg)
    )
}

/// Разобрать ответ `xray api bi -json <tag>`.
pub fn parse_balancer(body: &str, tag: &str) -> Option<BalancerFact> {
    let value: Value = serde_json::from_str(body).ok()?;
    let balancer = match find(&value, &["balancer"]) {
        Some(inner) if inner.is_object() => inner,
        _ => &value,
    };
    let override_tag = object(balancer, "override")
        .and_then(|o| string(o, &["target"]).map(|s| s.to_string()))
        .filter(|t| !t.is_empty());
    // principleTarget — объект {"tag": […]} (protojson), а не массив
    let selector = object(balancer, "principleTarget")
        .and_then(|o| array(o, "tag"))
        .map(|values| list_of_strings(values))
        .unwrap_or_default();
    Some(BalancerFact {
        tag: tag.to_string(),
        override_tag,
        selector,
    })
}

/// Разобрать `xray api statsquery -pattern outbound>>>` в tag → (up, down).
pub fn parse_traffic(body: &str) -> BTreeMap<String, (u64, u64)> {
    let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return out;
    };
    let Some(stats) = array(&value, "stat") else {
        return out;
    };
    for stat in stats {
        let Some(name) = string(stat, &["name"]) else {
            continue;
        };
        // outbound>>><tag>>>traffic>>>(uplink|downlink)
        let Some(rest) = name.strip_prefix("outbound>>>") else {
            continue;
        };
        let Some((tag, dir)) = rest.split_once(">>>traffic>>>") else {
            continue;
        };
        let value = number(stat, &["value"]).unwrap_or(0) as u64;
        let entry = out.entry(tag.to_string()).or_default();
        match dir {
            "uplink" => entry.0 = value,
            "downlink" => entry.1 = value,
            _ => {}
        }
    }
    out
}

/// Разобрать `xray api statsonlineiplist -all -include-traffic`.
pub fn parse_online(body: &str) -> Vec<OnlineUser> {
    let mut out = Vec::new();
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return out;
    };
    let Some(users) = array(&value, "users") else {
        return out;
    };
    for user in users {
        let label = string(user, &["email"]).unwrap_or_default().to_string();
        if label.is_empty() {
            continue;
        }
        let mut ips = Vec::new();
        if let Some(entries) = array(user, "ips") {
            for item in entries {
                let ip = string(item, &["ip", "IP"]).unwrap_or_default().to_string();
                let seen = number(item, &["last_seen", "lastSeen"]).unwrap_or(0) as u64;
                // xray отдаёт last_seen в секундах — нормализуем к мс
                let seen_ms = if seen < 10_000_000_000 {
                    seen * 1000
                } else {
                    seen
                };
                if !ip.is_empty() {
                    ips.push((ip, seen_ms));
                }
            }
        }
        let traffic = object(user, "traffic");
        out.push(OnlineUser {
            label,
            ips,
            uplink: traffic.and_then(|t| number(t, &["uplink"])).unwrap_or(0) as u64,
            downlink: traffic.and_then(|t| number(t, &["downlink"])).unwrap_or(0) as u64,
        });
    }
    out
}

/// Значение поля по одному из возможных имён (регистронезависимо):
/// protojson и текстовые режимы xray называют поля по-разному.
fn find<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let map = value.as_object()?;
    names.iter().find_map(|name| {
        map.iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    })
}

fn string<'a>(value: &'a Value, names: &[&str]) -> Option<&'a str> {
    find(value, names).and_then(Value::as_str)
}

fn number(value: &Value, names: &[&str]) -> Option<i64> {
    find(value, names).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_u64().map(|n| n as i64))
            .or_else(|| v.as_f64().map(|f| f as i64))
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

fn object<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    find(value, &[name]).filter(|v| v.is_object())
}

fn array<'a>(value: &'a Value, name: &str) -> Option<&'a Vec<Value>> {
    find(value, &[name]).and_then(Value::as_array)
}

fn list_of_strings(values: &[Value]) -> Vec<String> {
    values
        .iter()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

/// Смещение локальной зоны (сек): xray пишет локальное время без зоны.
/// Определяется через `date +%z`; при неудаче 0 — тогда возраст строк искажён
/// на величину зоны, но порядок строк не страдает.
pub fn local_offset_secs(runner: &dyn CommandRunner) -> i64 {
    match runner.run("date", &["+%z"]) {
        Ok(out) if out.code == 0 => parse_zone(&out.stdout),
        _ => 0,
    }
}

/// Разбор `+0300` / `-05:30` / `Z` в секунды.
pub fn parse_zone(value: &str) -> i64 {
    let v = value.trim();
    let (sign, rest) = match v.as_bytes().first() {
        Some(b'+') => (1i64, &v[1..]),
        Some(b'-') => (-1i64, &v[1..]),
        Some(b'Z') => return 0,
        _ => (1i64, v),
    };
    let digits: String = rest.chars().filter(|c| c.is_ascii_digit()).collect();
    match digits.len() {
        4 => {
            let hours: i64 = digits[..2].parse().unwrap_or(0);
            let minutes: i64 = digits[2..].parse().unwrap_or(0);
            sign * (hours * 3600 + minutes * 60)
        }
        2 => sign * digits.parse::<i64>().unwrap_or(0) * 3600,
        _ => 0,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::fallback::{write_snapshot, EventRecord, ExitSnapshot, PathSnapshot, Snapshot};
    use crate::state::{
        AccessLog, DefaultRoute, Entrance, Exit, PathKind, Probes, RealityInbound, RealityPath,
        XhttpPath,
    };
    use std::cell::RefCell;
    use std::path::PathBuf;

    /// Состояние из двух выходов: se (reality+xhttp), fr (reality).
    /// `label` делает путь снимка уникальным — параллельные тесты не затирают
    /// файл друг друга.
    pub(crate) fn state(label: &str) -> State {
        let reality = |host: &str| RealityPath {
            address: host.to_string(),
            port: 443,
            uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            server_name: "www.example.com".to_string(),
            public_key: "pk".to_string(),
            short_id: "ab".to_string(),
            fingerprint: "chrome".to_string(),
            flow: None,
        };
        let xhttp = |host: &str| XhttpPath {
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
        };
        let mut state = State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: "entrance-key".to_string(),
                    short_ids: vec!["ab".to_string()],
                    dest: "127.0.0.1:8443".to_string(),
                },
                awg: None,
                ru_egress_ip: None,
            },
            users: vec![],
            exits: vec![
                Exit {
                    name: "se".to_string(),
                    fwmark: 0x100,
                    force: ForceMode::Auto,
                    reality: Some(reality("se.example.net")),
                    xhttp: Some(xhttp("se.example.net")),
                    awg: None,
                    path_order: None,
                },
                Exit {
                    name: "fr".to_string(),
                    fwmark: 0x101,
                    force: ForceMode::Xhttp,
                    reality: Some(reality("fr.example.net")),
                    xhttp: Some(xhttp("fr.example.net")),
                    awg: None,
                    path_order: None,
                },
            ],
            pins: vec![crate::state::Pin {
                domain: "music.yandex.ru".to_string(),
                exit: "se".to_string(),
            }],
            custom_direct: vec![],
            custom_blocked: vec![],
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 3,
                timeout: "10s".to_string(),
            },
            default_route: DefaultRoute::Balancer,
            panel: Panel::default(),
        };
        state.panel.access_log = AccessLog {
            enabled: true,
            path: PathBuf::from("/tmp/vpn-chain-panel-test.log"),
        };
        state.panel.fallback_status_path = PathBuf::from(format!(
            "/tmp/vpn-chain-panel-snap-{}-{}.json",
            std::process::id(),
            label
        ));
        state
    }

    /// Мок API xray: ответы по аргументам, счётчик вызовов.
    pub(crate) struct FakeApi {
        responses: std::collections::BTreeMap<String, Result<String, String>>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeApi {
        pub(crate) fn new() -> Self {
            Self {
                responses: std::collections::BTreeMap::new(),
                calls: RefCell::new(Vec::new()),
            }
        }
        pub(crate) fn with(mut self, key: &str, body: &str) -> Self {
            self.responses.insert(key.to_string(), Ok(body.to_string()));
            self
        }
        pub(crate) fn failing(mut self, key: &str, error: &str) -> Self {
            self.responses
                .insert(key.to_string(), Err(error.to_string()));
            self
        }
    }

    impl XrayApi for FakeApi {
        fn api(&mut self, args: &[&str]) -> Result<String, String> {
            let key = args.join(" ");
            self.calls.borrow_mut().push(key.clone());
            self.responses
                .get(&key)
                .cloned()
                .unwrap_or_else(|| Err(format!("нет ответа на `{key}`")))
        }
    }

    /// Реальные ответы pinned v26.11.9, снятые локально (`xray api …`).
    const BI_WITH_OVERRIDE: &str = r#"{
    "balancer": {
        "override": { "target": "se-xhttp" },
        "principleTarget": { "tag": ["se-reality", "se-xhttp", "se-awg"] }
    }
}"#;
    const BI_NO_OVERRIDE: &str = r#"{
    "balancer": {
        "override": {},
        "principleTarget": { "tag": ["fr-xhttp"] }
    }
}"#;
    const STATS_TRAFFIC: &str = r#"{
    "stat": [
        { "name": "outbound>>>se-xhttp>>>traffic>>>downlink", "value": 2515 },
        { "name": "outbound>>>se-reality>>>traffic>>>downlink" },
        { "name": "outbound>>>se-xhttp>>>traffic>>>uplink", "value": 190 },
        { "name": "user>>>u1>>>traffic>>>uplink", "value": 5 }
    ]
}"#;
    const ONLINE_USERS: &str = r#"{
    "users": [
        {
            "email": "user-1-reality",
            "ips": [ { "ip": "192.0.2.10", "last_seen": 1798552300 } ],
            "traffic": { "uplink": 100, "downlink": 2000 }
        }
    ]
}"#;

    #[test]
    fn parses_real_api_payloads() {
        let fact = parse_balancer(BI_WITH_OVERRIDE, "bal-se").unwrap();
        assert_eq!(fact.override_tag.as_deref(), Some("se-xhttp"));
        assert_eq!(fact.selector, vec!["se-reality", "se-xhttp", "se-awg"]);
        let none = parse_balancer(BI_NO_OVERRIDE, "bal-fr").unwrap();
        assert_eq!(none.override_tag, None);
        assert_eq!(none.selector, vec!["fr-xhttp"]);

        let traffic = parse_traffic(STATS_TRAFFIC);
        // у счётчика без `value` ноль, user-счётчики не попадают
        assert_eq!(traffic.get("se-xhttp"), Some(&(190, 2515)));
        assert_eq!(traffic.get("se-reality"), Some(&(0, 0)));
        assert!(!traffic.contains_key("u1"));

        let online = parse_online(ONLINE_USERS);
        assert_eq!(online.len(), 1);
        assert_eq!(online[0].label, "user-1-reality");
        assert_eq!(online[0].downlink, 2000);
        assert_eq!(online[0].ips[0].0, "192.0.2.10");
        // last_seen в секундах нормализуется к мс
        assert_eq!(online[0].ips[0].1, 1798552300 * 1000);
        assert!(parse_online("{}").is_empty());
        assert!(parse_balancer("не json", "bal-x").is_none());
    }

    #[test]
    fn parses_timezones() {
        assert_eq!(parse_zone("+0300"), 3 * 3600);
        assert_eq!(parse_zone("-05:30"), -(5 * 3600 + 30 * 60));
        assert_eq!(parse_zone("Z"), 0);
        assert_eq!(parse_zone("+0000\n"), 0);
        assert_eq!(parse_zone("мусор"), 0);
    }

    pub(crate) fn snapshot(selection: Option<&str>, xhttp_alive: bool) -> Snapshot {
        // allowed отражает force выхода: у fr разрешён только xhttp
        let path = |exit: &str, kind: PathKind, tag: &str, port: u16, alive: bool| PathSnapshot {
            exit: exit.to_string(),
            kind,
            tag: tag.to_string(),
            socks_port: port,
            allowed: !(exit == "fr" && kind != PathKind::Xhttp),
            alive,
            ok_streak: if alive { 5 } else { 0 },
            fail_streak: if alive { 0 } else { 3 },
            last_probe_ms: Some(if alive { 120 } else { 9000 }),
            last_error: if alive {
                None
            } else {
                Some("таймаут".to_string())
            },
            last_probe_at_ms: Some(1_798_552_000_000),
        };
        Snapshot {
            version: crate::fallback::SNAPSHOT_VERSION,
            ts_ms: 1_798_552_000_000,
            ticks: 42,
            exits: vec![
                ExitSnapshot {
                    balancer: "bal-se".to_string(),
                    exit: Some("se".to_string()),
                    force: ForceMode::Auto,
                    selection: selection.map(str::to_string),
                    desired: selection.map(str::to_string),
                    paths: vec![
                        path("se", PathKind::Reality, "se-reality", 10800, true),
                        path("se", PathKind::Xhttp, "se-xhttp", 10801, xhttp_alive),
                    ],
                },
                ExitSnapshot {
                    balancer: "bal-fr".to_string(),
                    exit: Some("fr".to_string()),
                    force: ForceMode::Xhttp,
                    selection: Some("fr-xhttp".to_string()),
                    desired: Some("fr-xhttp".to_string()),
                    paths: vec![
                        path("fr", PathKind::Reality, "fr-reality", 10802, true),
                        path("fr", PathKind::Xhttp, "fr-xhttp", 10803, true),
                    ],
                },
            ],
            global: ExitSnapshot {
                balancer: GLOBAL_BALANCER_TAG.to_string(),
                exit: None,
                force: ForceMode::Auto,
                selection: selection.map(str::to_string),
                desired: selection.map(str::to_string),
                paths: vec![],
            },
            events: vec![EventRecord {
                at_ms: 1_798_551_000_000,
                balancer: "bal-se".to_string(),
                from: Some("se-reality".to_string()),
                to: Some("se-xhttp".to_string()),
                reason: "path-dead".to_string(),
            }],
        }
    }

    #[test]
    fn collect_merges_state_snapshot_and_api() {
        let state = state("merge");
        write_snapshot(
            &state.panel.fallback_status_path,
            &snapshot(Some("se-xhttp"), true),
        )
        .unwrap();
        let mut api = FakeApi::new()
            .with("bi -json bal-se", BI_WITH_OVERRIDE)
            .with("bi -json bal-fr", BI_NO_OVERRIDE)
            .with("statsquery -pattern outbound>>>", STATS_TRAFFIC)
            .with("statsonlineiplist -all -include-traffic", ONLINE_USERS)
            .with("statssys", r#"{"Uptime": 3600, "NumGoroutine": 30}"#);
        let now_ms = 1_798_552_060_000;
        let status = collect(&state, &mut api, now_ms, 0);

        assert!(status.xray_reachable);
        assert_eq!(status.xray_uptime_secs, Some(3600));
        assert_eq!(status.snapshot_age_secs, Some(60));
        assert!(!status.snapshot_stale());
        assert_eq!(status.exits.len(), 2);

        let se = status
            .exits
            .iter()
            .find(|e| e.exit.as_deref() == Some("se"))
            .unwrap();
        assert_eq!(se.selection.as_deref(), Some("se-xhttp"));
        assert_eq!(se.xray_override.as_deref(), Some("se-xhttp"));
        assert!(!se.diverged());
        assert_eq!(se.pins, 1);
        let reality = se
            .channels
            .iter()
            .find(|c| c.kind == PathKind::Reality)
            .unwrap();
        assert!(reality.alive);
        assert_eq!(reality.ok_streak, 5);
        // счётчики по тегу аутбунда
        assert_eq!(reality.tag, "se-reality");
        let xhttp = se
            .channels
            .iter()
            .find(|c| c.kind == PathKind::Xhttp)
            .unwrap();
        assert_eq!((xhttp.up, xhttp.down), (190, 2515));
        assert!(xhttp.selected && xhttp.active_in_xray);
        assert!(!xhttp.forced);

        // force из состояния: у fr закреплён xhttp, reality — вне кандидатов
        let fr = status
            .exits
            .iter()
            .find(|e| e.exit.as_deref() == Some("fr"))
            .unwrap();
        assert_eq!(fr.force, ForceMode::Xhttp);
        let fr_reality = fr
            .channels
            .iter()
            .find(|c| c.kind == PathKind::Reality)
            .unwrap();
        assert!(!fr_reality.candidate);
        // override xray отсутствует, а контроллер хочет fr-xhttp → расхождение
        assert_eq!(fr.xray_override, None);
        assert!(fr.diverged());
        assert!(fr.warnings.iter().any(|w| w.contains("намерение")));

        // по одному вызову на балансировщик (два выхода + bal-auto) и по одному
        // на блок счётчиков — панель не дерёт API на каждый HTTP-запрос
        let calls = api.calls.borrow();
        assert_eq!(calls.iter().filter(|c| c.starts_with("bi ")).count(), 3);
        assert_eq!(
            calls.iter().filter(|c| c.starts_with("statsquery")).count(),
            1
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.starts_with("statsonlineiplist"))
                .count(),
            1
        );
        std::fs::remove_file(&state.panel.fallback_status_path).ok();
    }

    #[test]
    fn collect_marks_dead_path_and_stale_snapshot() {
        let state = state("stale");
        write_snapshot(
            &state.panel.fallback_status_path,
            &snapshot(Some("se-reality"), false),
        )
        .unwrap();
        let mut api = FakeApi::new()
            .with("bi -json bal-se", BI_WITH_OVERRIDE)
            .with("bi -json bal-fr", BI_NO_OVERRIDE)
            .with("statsquery -pattern outbound>>>", STATS_TRAFFIC)
            .with("statsonlineiplist -all -include-traffic", "{}")
            .with("statssys", r#"{"Uptime": 10}"#);
        // на 10 минут позже отметки снимка → устарел (stale_after_secs = 90)
        let status = collect(&state, &mut api, 1_798_552_600_000, 0);
        assert!(status.snapshot_stale());
        let se = status
            .exits
            .iter()
            .find(|e| e.exit.as_deref() == Some("se"))
            .unwrap();
        let xhttp = se
            .channels
            .iter()
            .find(|c| c.kind == PathKind::Xhttp)
            .unwrap();
        assert!(!xhttp.alive);
        assert_eq!(xhttp.fail_streak, 3);
        assert_eq!(xhttp.last_error.as_deref(), Some("таймаут"));
        assert!(se.warnings.iter().any(|w| w.contains("устарел")));
        assert!(status.online.is_empty());
        std::fs::remove_file(&state.panel.fallback_status_path).ok();
    }

    #[test]
    fn collect_survives_unreachable_xray_and_missing_snapshot() {
        let mut state = state("offline");
        std::fs::remove_file(&state.panel.fallback_status_path).ok();
        // устаревший формат снимка тоже не должен ронять панель
        std::fs::write(&state.panel.fallback_status_path, "{ version: 99 ").unwrap();
        state.panel.access_log.enabled = false;
        let mut api = FakeApi::new().failing("bi -json bal-se", "connect: connection refused");
        let status = collect(&state, &mut api, 1_798_552_000_000, 0);
        assert!(!status.xray_reachable);
        assert_eq!(status.snapshot_age_secs, None);
        assert!(status.snapshot_error.is_some());
        assert!(!status.api_errors.is_empty());
        // каналы всё равно нарисованы (из плана проб), но без данных проб
        let se = status
            .exits
            .iter()
            .find(|e| e.exit.as_deref() == Some("se"))
            .unwrap();
        assert_eq!(se.channels.len(), 2);
        assert!(se.channels.iter().all(|c| !c.probed));
        assert!(!status.access.enabled);
        std::fs::remove_file(&state.panel.fallback_status_path).ok();
    }

    #[test]
    fn read_snapshot_rejects_other_version() {
        let path = PathBuf::from(format!(
            "/tmp/vpn-chain-panel-ver-{}.json",
            std::process::id()
        ));
        let mut snap = snapshot(Some("se-reality"), true);
        snap.version = 7;
        write_snapshot(&path, &snap).unwrap();
        let error = read_snapshot(&path).unwrap_err();
        assert!(error.contains("версия снимка"), "{error}");
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn local_offset_uses_date_and_survives_failure() {
        struct DateOk;
        struct DateBad;
        impl crate::awg_apply::CommandRunner for DateOk {
            fn run(
                &self,
                _p: &str,
                _a: &[&str],
            ) -> Result<crate::awg_apply::CommandOutput, String> {
                Ok(crate::awg_apply::CommandOutput {
                    code: 0,
                    stdout: "+0300\n".to_string(),
                    stderr: String::new(),
                })
            }
            fn spawn(&self, _p: &str, _a: &[&str]) -> Result<(), String> {
                Ok(())
            }
            fn spawn_with_env(
                &self,
                _p: &str,
                _a: &[&str],
                _e: &[(&str, &str)],
            ) -> Result<(), String> {
                Ok(())
            }
        }
        impl crate::awg_apply::CommandRunner for DateBad {
            fn run(
                &self,
                _p: &str,
                _a: &[&str],
            ) -> Result<crate::awg_apply::CommandOutput, String> {
                Err("нет команды date".to_string())
            }
            fn spawn(&self, _p: &str, _a: &[&str]) -> Result<(), String> {
                Ok(())
            }
            fn spawn_with_env(
                &self,
                _p: &str,
                _a: &[&str],
                _e: &[(&str, &str)],
            ) -> Result<(), String> {
                Ok(())
            }
        }
        assert_eq!(local_offset_secs(&DateOk), 3 * 3600);
        assert_eq!(local_offset_secs(&DateBad), 0);
    }
}
