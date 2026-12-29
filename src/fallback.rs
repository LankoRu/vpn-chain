//! Контроллер детерминированного перебора протоколов выхода (M6.5).
//!
//! Для каждого выхода поддерживается очередь приоритета путей
//! (`Exit::effective_queue`): трафик идёт через первый живой путь;
//! переключение — только после `dead_after` подряд неудачных проб, возврат
//! к более приоритетному — после `alive_after` успехов и истечения
//! `switch_backoff`. Живой выбранный путь никогда не ротируется. Выбор
//! фиксируется override'ом балансировщика через `xray api bo` без рестарта
//! xray; при падении всех путей override снимается (работает fallback
//! конфига: block для пина, direct для bal-auto).
//!
//! Проба пути — GET через тестовый SOCKS-инбаунд этого пути с дочитыванием
//! 64 КБ (ловит заморозку данных после ~16 КБ, грабля 1).

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::awg_apply::CommandRunner;
use crate::render::{probe_plan, ProbePath};
use crate::state::{force_kind, ForceMode, PathKind, State};

pub const DEFAULT_DEAD_AFTER: u32 = 3;
pub const DEFAULT_ALIVE_AFTER: u32 = 2;
pub const DEFAULT_SWITCH_BACKOFF: Duration = Duration::from_secs(90);
/// Через сколько тиков повторно выставить override (путь на случай очень
/// редких проб; основной механизм — `RECONCILE_AFTER` по времени).
pub const RECONCILE_EVERY_TICKS: u64 = 10;

/// Как часто заново выставить текущие override: после рестарта xray или
/// внешнего `xray api bo -r` выбор теряется, и время (а не число тиков)
/// задаёт, за сколько он вернётся.
pub const RECONCILE_AFTER: Duration = Duration::from_secs(60);

/// Событие переключения для лога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub balancer: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub reason: &'static str,
}

/// Результат одной пробы пути: живость, длительность и причина отказа.
/// Длительность и ошибка нужны панели, чтобы отличать «медленно» от «лежит».
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutcome {
    pub alive: bool,
    pub elapsed_ms: u64,
    pub error: Option<String>,
}

/// Проба одного пути: true — путь жив (получено ~64 КБ данных).
pub trait PathProbe {
    fn alive(&self, socks_port: u16) -> bool;

    /// Полный результат пробы. Дефолт — только живость: достаточно мок-проб
    /// в тестах контроллера, где длительность не важна.
    fn outcome(&self, socks_port: u16) -> ProbeOutcome {
        ProbeOutcome {
            alive: self.alive(socks_port),
            elapsed_ms: 0,
            error: None,
        }
    }
}

/// Сколько записей переключений держать в снимке состояния.
pub const EVENT_RING: usize = 20;

/// Установка/снятие override'а балансировщика.
pub trait BalancerOverride {
    fn set(&mut self, balancer: &str, tag: &str) -> Result<(), String>;
    fn remove(&mut self, balancer: &str) -> Result<(), String>;
}

/// Реализация поверх `xray api bo` (pinned v26.11.9).
pub struct XrayBalancerOverride<R: CommandRunner> {
    pub runner: R,
    pub xray_bin: PathBuf,
    pub server: String,
}

impl<R: CommandRunner> BalancerOverride for XrayBalancerOverride<R> {
    fn set(&mut self, balancer: &str, tag: &str) -> Result<(), String> {
        self.call(&["api", "bo", "-b", balancer, tag])
    }

    fn remove(&mut self, balancer: &str) -> Result<(), String> {
        self.call(&["api", "bo", "-b", balancer, "-r"])
    }
}

impl<R: CommandRunner> XrayBalancerOverride<R> {
    fn call(&mut self, args: &[&str]) -> Result<(), String> {
        let bin = self.xray_bin.display().to_string();
        let mut full = vec![bin.as_str()];
        full.extend_from_slice(&args[..2]);
        full.extend(["--server", &self.server, "-t", "5"]);
        full.extend_from_slice(&args[2..]);
        let output = self.runner.run(&bin, &full[1..])?;
        if output.code == 0 {
            Ok(())
        } else {
            Err(format!(
                "xray api ({}): код {}",
                args.join(" "),
                output.code
            ))
        }
    }
}

/// Реальная проба: SOCKS5 + HTTP GET, дочитывание тела.
pub struct SocksHttpGetProbe {
    /// URL вида `http://host[:port]/path` (SOCKS туннелирует TCP, TLS на выходе не нужен).
    pub url: String,
    pub timeout: Duration,
    /// Сколько байт тела считать успехом (заморозка режет после ~16 КБ).
    pub min_body_bytes: usize,
}

impl PathProbe for SocksHttpGetProbe {
    fn alive(&self, socks_port: u16) -> bool {
        self.outcome(socks_port).alive
    }

    fn outcome(&self, socks_port: u16) -> ProbeOutcome {
        let start = Instant::now();
        let (alive, error) = match self.try_probe(socks_port) {
            Ok(bytes) if bytes >= self.min_body_bytes => (true, None),
            Ok(bytes) => (
                false,
                Some(format!(
                    "получено {bytes} байт, нужно не менее {}",
                    self.min_body_bytes
                )),
            ),
            Err(e) => (false, Some(e.to_string())),
        };
        ProbeOutcome {
            alive,
            elapsed_ms: start.elapsed().as_millis() as u64,
            error,
        }
    }
}

impl SocksHttpGetProbe {
    fn try_probe(&self, socks_port: u16) -> std::io::Result<usize> {
        let (host, port, path) =
            split_http_url(&self.url).ok_or_else(|| std::io::Error::other("плохой URL пробы"))?;
        let addr = ("127.0.0.1", socks_port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::other("нет адреса loopback"))?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        // SOCKS5 greeting: версия 5, один метод — без аутентификации.
        stream.write_all(&[0x05, 0x01, 0x00])?;
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply)?;
        if reply != [0x05, 0x00] {
            return Err(std::io::Error::other("SOCKS5 не принял метод"));
        }
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&req)?;
        // Ответ: VER, REP, RSV, ATYP + bound-адрес.
        let mut head = [0u8; 4];
        stream.read_exact(&mut head)?;
        if head[1] != 0x00 {
            return Err(std::io::Error::other("SOCKS5 CONNECT отклонён"));
        }
        match head[3] {
            0x01 => stream.read_exact(&mut [0u8; 6])?,
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len)?;
                stream.read_exact(&mut vec![0u8; len[0] as usize + 2])?;
            }
            0x04 => stream.read_exact(&mut [0u8; 18])?,
            other => return Err(std::io::Error::other(format!("unknown ATYP {other}"))),
        }
        // write_fmt у TcpStream не ретраит EINTR/недопис — только write_all
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes())?;
        let mut buf: Vec<u8> = Vec::with_capacity(70 * 1024);
        let mut chunk = [0u8; 8 * 1024];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > 200 * 1024 {
                        break;
                    }
                }
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break
                }
                Err(e) => return Err(e),
            }
        }
        let body = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|i| buf.len() - i - 4)
            .unwrap_or(0);
        Ok(body)
    }
}

fn split_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
            (h, p.parse().ok()?)
        }
        _ => (authority, 80),
    };
    if host.is_empty() || host.contains(':') {
        return None;
    }
    Some((host.to_string(), port, format!("/{path}")))
}

#[derive(Debug, Clone)]
struct PathRt {
    path: ProbePath,
    allowed: bool,
    alive: bool,
    fail_streak: u32,
    ok_streak: u32,
    /// Момент последней пробы (wall-clock — уходит в снимок состояния).
    last_probe_at: Option<SystemTime>,
    /// Длительность последней пробы, мс.
    last_probe_ms: Option<u64>,
    /// Причина отказа последней пробы (None — проба успешна).
    last_error: Option<String>,
}

#[derive(Debug)]
struct BalancerRt {
    queue: Vec<PathRt>,
    current: Option<String>,
    last_switch: Option<Instant>,
    /// Режим force выхода: перечитывается из состояния (`sync_state`).
    force: ForceMode,
}

impl BalancerRt {
    /// Целевой тег. `force` прикрепляет выход к своему пути жёстко — даже если
    /// путь мёртв (иначе без перерендера конфига xray увёл бы трафик на
    /// живой не-forced путь из старого селектора). Иначе — первый живой по
    /// очереди.
    fn target(&self) -> Option<&str> {
        if self.force != ForceMode::Auto {
            if let Some(kind) = force_kind(self.force) {
                if let Some(p) = self.queue.iter().find(|p| p.path.kind == kind) {
                    return Some(p.path.tag.as_str());
                }
            }
        }
        self.queue
            .iter()
            .find(|p| p.alive && p.allowed)
            .map(|p| p.path.tag.as_str())
    }

    fn is_alive(&self, tag: &str) -> bool {
        self.queue
            .iter()
            .any(|p| p.path.tag == tag && p.alive && p.allowed)
    }

    /// to стоит выше текущего по очереди — это возврат к приоритету.
    fn is_return(&self, to: Option<&str>) -> bool {
        let rank = |tag: &str| self.queue.iter().position(|p| p.path.tag == tag);
        match (to, &self.current) {
            (Some(next), Some(cur)) => match (rank(next), rank(cur)) {
                (Some(a), Some(b)) => a < b,
                _ => false,
            },
            _ => false,
        }
    }
}

/// Состояние контроллера перебора.
pub struct FallbackController {
    order: Vec<String>,
    balancers: BTreeMap<String, BalancerRt>,
    global: BalancerRt,
    config: FallbackConfig,
    ticks: u64,
    /// Кольцо последних переключений с wall-clock отметкой (для снимка).
    events: VecDeque<EventRecord>,
    /// Когда последний раз заново выставляли override.
    last_reconcile: Instant,
}

/// Параметры порогов контроллера.
#[derive(Debug, Clone)]
pub struct FallbackConfig {
    pub dead_after: u32,
    pub alive_after: u32,
    pub switch_backoff: Duration,
}

impl Default for FallbackConfig {
    fn default() -> Self {
        Self {
            dead_after: DEFAULT_DEAD_AFTER,
            alive_after: DEFAULT_ALIVE_AFTER,
            switch_backoff: DEFAULT_SWITCH_BACKOFF,
        }
    }
}

impl FallbackController {
    pub fn new(state: &State, config: FallbackConfig) -> Result<Self, String> {
        let plan = probe_plan(state).map_err(|e| e.to_string())?;
        let mut balancers: BTreeMap<String, BalancerRt> = BTreeMap::new();
        let mut order = Vec::new();
        for exit in &state.exits {
            let balancer = exit_balancer_tag(&exit.name);
            let queue = plan
                .iter()
                .filter(|p| p.exit == exit.name)
                .map(|path| PathRt {
                    allowed: force_allows(exit.force, path.kind),
                    alive: true,
                    fail_streak: 0,
                    ok_streak: 0,
                    last_probe_at: None,
                    last_probe_ms: None,
                    last_error: None,
                    path: path.clone(),
                })
                .collect();
            balancers.insert(
                balancer.clone(),
                BalancerRt {
                    queue,
                    current: None,
                    last_switch: None,
                    force: exit.force,
                },
            );
            order.push(balancer);
        }
        let global = BalancerRt {
            queue: plan
                .iter()
                .map(|path| PathRt {
                    allowed: state
                        .exits
                        .iter()
                        .find(|e| e.name == path.exit)
                        .is_some_and(|e| force_allows(e.force, path.kind)),
                    alive: true,
                    fail_streak: 0,
                    ok_streak: 0,
                    last_probe_at: None,
                    last_probe_ms: None,
                    last_error: None,
                    path: path.clone(),
                })
                .collect(),
            current: None,
            last_switch: None,
            // Для глобального балансировщика force не единичного выхода, а
            // фильтр по каждому выходу (уже учтён в `allowed`).
            force: ForceMode::Auto,
        };
        Ok(Self {
            order,
            balancers,
            global,
            config,
            ticks: 0,
            events: VecDeque::new(),
            last_reconcile: Instant::now(),
        })
    }

    /// Один цикл: пробы + решения. Возвращает события переключений.
    pub fn tick(&mut self, probe: &dyn PathProbe, api: &mut dyn BalancerOverride) -> Vec<Event> {
        self.tick_at(probe, api, Instant::now())
    }

    fn tick_at(
        &mut self,
        probe: &dyn PathProbe,
        api: &mut dyn BalancerOverride,
        now: Instant,
    ) -> Vec<Event> {
        self.ticks += 1;
        let mut events = Vec::new();
        let wall = SystemTime::now();
        let mut results: BTreeMap<u16, ProbeOutcome> = BTreeMap::new();
        for balancer in self.order.clone() {
            let rt = &self.balancers[&balancer];
            for p in &rt.queue {
                results
                    .entry(p.path.socks_port)
                    .or_insert_with_key(|port| probe.outcome(*port));
            }
        }
        let update = |queue: &mut Vec<PathRt>, config: &FallbackConfig| {
            for p in queue {
                let outcome = &results[&p.path.socks_port];
                p.last_probe_at = Some(wall);
                p.last_probe_ms = Some(outcome.elapsed_ms);
                p.last_error = outcome.error.clone();
                let alive = outcome.alive;
                if alive {
                    p.fail_streak = 0;
                    p.ok_streak += 1;
                    if !p.alive && p.ok_streak >= config.alive_after {
                        p.alive = true;
                    }
                } else {
                    p.ok_streak = 0;
                    p.fail_streak += 1;
                    if p.alive && p.fail_streak >= config.dead_after {
                        p.alive = false;
                    }
                }
            }
        };
        for balancer in self.order.clone() {
            let config = &self.config;
            let rt = self
                .balancers
                .get_mut(&balancer)
                .expect("известный balancer");
            update(&mut rt.queue, config);
        }
        let config = &self.config;
        update(&mut self.global.queue, config);
        for balancer in self.order.clone() {
            let Some(rt) = self.balancers.get_mut(&balancer) else {
                continue;
            };
            Self::apply(balancer, rt, now, &self.config, api, &mut events);
        }
        Self::apply(
            crate::render::GLOBAL_BALANCER_TAG.to_string(),
            &mut self.global,
            now,
            &self.config,
            api,
            &mut events,
        );
        for event in &events {
            self.events.push_back(EventRecord {
                at_ms: epoch_ms(wall),
                balancer: event.balancer.clone(),
                from: event.from.clone(),
                to: event.to.clone(),
                reason: event.reason.to_string(),
            });
        }
        while self.events.len() > EVENT_RING {
            self.events.pop_front();
        }
        events
    }

    fn apply(
        balancer: String,
        rt: &mut BalancerRt,
        now: Instant,
        config: &FallbackConfig,
        api: &mut dyn BalancerOverride,
        events: &mut Vec<Event>,
    ) {
        let target = rt.target().map(str::to_string);
        if target == rt.current {
            return;
        }
        let current_dead = rt.current.as_ref().is_none_or(|cur| !rt.is_alive(cur));
        // Возврат к приоритету — только после backoff; failover мёртвого — сразу.
        if rt.is_return(target.as_deref()) && !current_dead {
            if let Some(since) = rt.last_switch {
                if now.duration_since(since) < config.switch_backoff {
                    return;
                }
            }
        }
        let was_initial = rt.current.is_none();
        let result = match &target {
            Some(tag) => api.set(&balancer, tag),
            None => api.remove(&balancer),
        };
        if result.is_err() {
            return;
        }
        events.push(Event {
            balancer,
            from: rt.current.clone(),
            to: target.clone(),
            reason: if target.is_none() {
                "no-alive-path"
            } else if was_initial {
                "initial"
            } else if current_dead {
                "path-dead"
            } else {
                "recovery"
            },
        });
        rt.current = target;
        rt.last_switch = Some(now);
    }

    /// Пора ли заново выставлять override (по времени, а не по тикам: иначе
    /// потеря выбора после рестарта xray или внешнего `api bo -r` ждала бы
    /// `RECONCILE_EVERY_TICKS × probes.interval`).
    pub fn reconcile_due(&mut self, now: Instant) -> bool {
        if now.duration_since(self.last_reconcile) >= RECONCILE_AFTER {
            self.last_reconcile = now;
            return true;
        }
        false
    }

    /// Повторно выставить текущие override (после рестарта xray они теряются).
    pub fn reassert(&mut self, api: &mut dyn BalancerOverride) {
        let mut desired: Vec<(String, String)> = Vec::new();
        for balancer in self.order.clone() {
            if let Some(rt) = self.balancers.get(&balancer) {
                if let Some(tag) = &rt.current {
                    desired.push((balancer.clone(), tag.clone()));
                }
            }
        }
        if let Some(tag) = &self.global.current {
            desired.push((crate::render::GLOBAL_BALANCER_TAG.to_string(), tag.clone()));
        }
        for (balancer, tag) in desired {
            if let Err(e) = api.set(&balancer, &tag) {
                eprintln!("fallback: reassert {balancer}: {e}");
            }
        }
    }

    pub fn tick_count(&self) -> u64 {
        self.ticks
    }

    pub fn selections(&self) -> BTreeMap<String, Option<String>> {
        let mut out: BTreeMap<String, Option<String>> = BTreeMap::new();
        for balancer in &self.order {
            out.insert(balancer.clone(), self.balancers[balancer].current.clone());
        }
        out.insert(
            crate::render::GLOBAL_BALANCER_TAG.to_string(),
            self.global.current.clone(),
        );
        out
    }

    /// Снимок состояния для панели (читатели — `vpn-chain panel`). Проб не
    /// выполняет: только то, что контроллер уже узнал на прошлых тиках.
    pub fn snapshot(&self, now: SystemTime) -> Snapshot {
        let paths = |rt: &BalancerRt| {
            rt.queue
                .iter()
                .map(|p| PathSnapshot {
                    exit: p.path.exit.clone(),
                    kind: p.path.kind,
                    tag: p.path.tag.clone(),
                    socks_port: p.path.socks_port,
                    allowed: p.allowed,
                    alive: p.alive,
                    ok_streak: p.ok_streak,
                    fail_streak: p.fail_streak,
                    last_probe_ms: p.last_probe_ms,
                    last_error: p.last_error.clone(),
                    last_probe_at_ms: p.last_probe_at.map(epoch_ms),
                })
                .collect()
        };
        let exits = self
            .order
            .iter()
            .filter_map(|balancer| {
                self.balancers.get(balancer).map(|rt| ExitSnapshot {
                    balancer: balancer.clone(),
                    exit: Some(
                        balancer
                            .strip_prefix("bal-")
                            .unwrap_or(balancer)
                            .to_string(),
                    ),
                    force: rt.force,
                    selection: rt.current.clone(),
                    desired: rt.target().map(str::to_string),
                    paths: paths(rt),
                })
            })
            .collect();
        Snapshot {
            version: SNAPSHOT_VERSION,
            ts_ms: epoch_ms(now),
            ticks: self.ticks,
            exits,
            global: ExitSnapshot {
                balancer: crate::render::GLOBAL_BALANCER_TAG.to_string(),
                exit: None,
                force: self.global.force,
                selection: self.global.current.clone(),
                desired: self.global.target().map(str::to_string),
                paths: paths(&self.global),
            },
            events: self.events.iter().cloned().collect(),
        }
    }

    /// Перечитать режимы force из состояния: панель или CLI могли сменить его
    /// без перерендера xray-конфига. Схема путей (порты проб) меняться не
    /// должна — при её изменении нужна перезагрузка контроллера.
    pub fn sync_state(&mut self, state: &State) -> Result<(), String> {
        let plan = probe_plan(state).map_err(|e| e.to_string())?;
        let by_port: BTreeMap<u16, &ProbePath> = plan.iter().map(|p| (p.socks_port, p)).collect();
        let order = self.order.clone();
        for balancer in &order {
            let Some(exit) = state
                .exits
                .iter()
                .find(|e| exit_balancer_tag(&e.name) == *balancer)
            else {
                return Err(format!("выход {balancer} исчез из состояния"));
            };
            let Some(rt) = self.balancers.get_mut(balancer) else {
                continue;
            };
            rt.force = exit.force;
            for p in &mut rt.queue {
                let src = by_port
                    .get(&p.path.socks_port)
                    .ok_or_else(|| format!("порт {} пропал из схемы проб", p.path.socks_port))?;
                if src.tag != p.path.tag {
                    return Err(format!(
                        "тег пути на порту {} изменился: {} -> {}",
                        p.path.socks_port, p.path.tag, src.tag
                    ));
                }
                p.allowed = force_allows(exit.force, src.kind);
            }
        }
        for p in &mut self.global.queue {
            let src = by_port
                .get(&p.path.socks_port)
                .ok_or_else(|| format!("порт {} пропал из схемы проб", p.path.socks_port))?;
            let force = state
                .exits
                .iter()
                .find(|e| e.name == src.exit)
                .ok_or_else(|| format!("выход {} пропал из состояния", src.exit))?
                .force;
            p.allowed = force_allows(force, src.kind);
        }
        Ok(())
    }

    /// Тест-хук: сдвинуть время последней сверки override.
    #[cfg(test)]
    pub fn set_last_reconcile(&mut self, at: Instant) {
        self.last_reconcile = at;
    }

    /// Тест-хук: подставить время последнего переключения конкретного balancer'а.
    #[cfg(test)]
    fn set_last_switch(&mut self, balancer: &str, at: Instant) {
        if balancer == crate::render::GLOBAL_BALANCER_TAG {
            self.global.last_switch = Some(at);
        } else if let Some(rt) = self.balancers.get_mut(balancer) {
            rt.last_switch = Some(at);
        }
    }
}

fn force_allows(force: ForceMode, kind: PathKind) -> bool {
    matches!(
        (force, kind),
        (ForceMode::Auto, _)
            | (ForceMode::Reality, PathKind::Reality)
            | (ForceMode::Xhttp, PathKind::Xhttp)
            | (ForceMode::Awg, PathKind::Awg)
    )
}

fn exit_balancer_tag(name: &str) -> String {
    format!("bal-{name}")
}

/// Миллисекунды с эпохи Unix (0 на инвертированных часах — хуже не бывает).
fn epoch_ms(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Версия формата снимка состояния контроллера.
pub const SNAPSHOT_VERSION: u8 = 1;

/// Запись о переключении в снимке.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    pub at_ms: u64,
    pub balancer: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub reason: String,
}

/// Состояние одного пути выхода.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathSnapshot {
    pub exit: String,
    pub kind: PathKind,
    pub tag: String,
    pub socks_port: u16,
    /// Путь разрешён force (иначе он не кандидат, но пробуется).
    pub allowed: bool,
    pub alive: bool,
    pub ok_streak: u32,
    pub fail_streak: u32,
    pub last_probe_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_probe_at_ms: Option<u64>,
}

/// Состояние одного балансировщика (выхода или глобального).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitSnapshot {
    pub balancer: String,
    /// Имя выхода; None для глобального `bal-auto`.
    pub exit: Option<String>,
    pub force: ForceMode,
    /// Фактически выставленный override (намерение контроллера).
    pub selection: Option<String>,
    /// Куда контроллер должен закрепить по очереди/force сейчас.
    pub desired: Option<String>,
    pub paths: Vec<PathSnapshot>,
}

/// Снимок состояния контроллера перебора (см. design D3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u8,
    /// Отметка записи, мс с эпохи — по ней читатель считает устаревание.
    pub ts_ms: u64,
    pub ticks: u64,
    pub exits: Vec<ExitSnapshot>,
    pub global: ExitSnapshot,
    pub events: Vec<EventRecord>,
}

/// Атомарно записать снимок состояния: temp + rename, файл 0600, каталог 0700.
pub fn write_snapshot(path: &Path, snapshot: &Snapshot) -> Result<(), String> {
    let body =
        serde_json::to_vec_pretty(snapshot).map_err(|e| format!("сериализация снимка: {e}"))?;
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() && !dir.exists() {
            // Права 0700 ставим только созданному каталогу: чужой каталог
            // (например /tmp) трогать нельзя.
            std::fs::create_dir_all(dir).map_err(|e| format!("каталог {}: {e}", dir.display()))?;
            set_mode(dir, 0o700)?;
        }
    }
    let name = path
        .file_name()
        .ok_or_else(|| format!("нет имени у файла {}", path.display()))?;
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let mut file =
        std::fs::File::create(&tmp).map_err(|e| format!("запись {}: {e}", tmp.display()))?;
    file.write_all(&body)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("запись {}: {e}", tmp.display()))?;
    set_mode(&tmp, 0o600)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("перенос {}: {e}", path.display())
    })?;
    Ok(())
}

/// Прочитать снимок состояния контроллера (парная операция к `write_snapshot`).
pub fn read_snapshot(path: &Path) -> Result<Snapshot, String> {
    let body =
        std::fs::read_to_string(path).map_err(|e| format!("чтение {}: {e}", path.display()))?;
    let snapshot: Snapshot =
        serde_json::from_str(&body).map_err(|e| format!("разбор {}: {e}", path.display()))?;
    if snapshot.version != SNAPSHOT_VERSION {
        return Err(format!(
            "версия снимка {} не совпадает с {}",
            snapshot.version, SNAPSHOT_VERSION
        ));
    }
    Ok(snapshot)
}

/// Права файла/каталога (unix; на прочих платформах — no-op).
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("права {}: {e}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

/// Разбор интервала вида `30s`/`5m`/`60` (секунды по умолчанию).
pub fn parse_probe_interval(value: &str) -> Option<Duration> {
    let v = value.trim();
    if let Some(num) = v.strip_suffix('s') {
        num.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else if let Some(num) = v.strip_suffix('m') {
        num.trim()
            .parse::<u64>()
            .ok()
            .map(|n| Duration::from_secs(n * 60))
    } else {
        v.parse::<u64>().ok().map(Duration::from_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::render;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn state() -> State {
        use crate::state::{
            DefaultRoute, Entrance, Exit, ForceMode, Panel, Probes, RealityInbound, RealityPath,
            XhttpPath,
        };
        State {
            entrance: Entrance {
                domain: "vpn.example.org".to_string(),
                reality: RealityInbound {
                    private_key: "entrance-private-key".to_string(),
                    short_ids: vec!["ab12".to_string()],
                    dest: "127.0.0.1:8443".to_string(),
                },
                awg: None,
                ru_egress_ip: None,
            },
            users: vec![],
            exits: vec![Exit {
                name: "se".to_string(),
                fwmark: 0x100,
                force: ForceMode::Auto,
                reality: Some(RealityPath {
                    address: "se.example.net".to_string(),
                    port: 443,
                    uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                    server_name: "www.example.com".to_string(),
                    public_key: "reality-public-key".to_string(),
                    short_id: "ab12".to_string(),
                    fingerprint: "chrome".to_string(),
                    flow: None,
                }),
                xhttp: Some(XhttpPath {
                    address: "se.example.net".to_string(),
                    port: 8443,
                    uuid: "22222222-2222-2222-2222-222222222222".to_string(),
                    server_name: "cdn.example.com".to_string(),
                    path: "/xhttp".to_string(),
                    mode: "auto".to_string(),
                    host: "cdn.example.com".to_string(),
                    fingerprint: "chrome".to_string(),
                    public_key: None,
                    short_id: String::new(),
                }),
                awg: None,
                path_order: None,
            }],
            pins: vec![],
            custom_direct: vec![],
            custom_blocked: vec![],
            probes: Probes {
                interval: "30s".to_string(),
                sampling: 5,
                timeout: "10s".to_string(),
            },
            default_route: DefaultRoute::Balancer,
            panel: Panel::default(),
        }
    }

    /// Мок-пробы: порт -> живость (обновляется тестом).
    #[derive(Clone, Default)]
    struct MockProbe {
        dead: Rc<RefCell<Vec<u16>>>,
    }

    impl MockProbe {
        fn kill(&self, port: u16) {
            self.dead.borrow_mut().push(port);
        }
        fn revive(&self, port: u16) {
            self.dead.borrow_mut().retain(|p| *p != port);
        }
    }

    impl PathProbe for MockProbe {
        fn alive(&self, socks_port: u16) -> bool {
            !self.dead.borrow().contains(&socks_port)
        }
    }

    #[derive(Default)]
    struct MockApi {
        calls: Vec<String>,
    }

    impl BalancerOverride for MockApi {
        fn set(&mut self, balancer: &str, tag: &str) -> Result<(), String> {
            self.calls.push(format!("set {balancer} {tag}"));
            Ok(())
        }
        fn remove(&mut self, balancer: &str) -> Result<(), String> {
            self.calls.push(format!("remove {balancer}"));
            Ok(())
        }
    }

    fn controller() -> FallbackController {
        FallbackController::new(&state(), FallbackConfig::default()).unwrap()
    }

    #[test]
    fn selects_first_alive_in_order_without_touching_live() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        let events = c.tick(&probe, &mut api);
        // се-реальность первая в очереди bal-se и bal-auto.
        assert!(api.calls.contains(&"set bal-se se-reality".to_string()));
        assert!(api.calls.contains(&"set bal-auto se-reality".to_string()));
        assert_eq!(events.len(), 2);
        api.calls.clear();
        let events = c.tick(&probe, &mut api);
        assert!(api.calls.is_empty());
        assert!(events.is_empty());
    }

    #[test]
    fn switches_after_dead_after_and_not_earlier() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        let se_reality = c.global.queue[0].path.socks_port;
        probe.kill(se_reality);
        // dead_after=3: первые два тика — жив, переключений нет.
        for _ in 0..2 {
            assert!(c.tick(&probe, &mut api).is_empty());
        }
        let events = c.tick(&probe, &mut api);
        let switch = events
            .iter()
            .find(|e| e.balancer == "bal-se")
            .expect("bal-se переключился");
        assert_eq!(switch.to.as_deref(), Some("se-xhttp"));
        assert_eq!(switch.reason, "path-dead");
        let global = events
            .iter()
            .find(|e| e.balancer == render::GLOBAL_BALANCER_TAG)
            .unwrap();
        assert_eq!(global.to.as_deref(), Some("se-xhttp"));
    }

    #[test]
    fn return_requires_backoff_then_happens() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        let port = c.global.queue[0].path.socks_port;
        probe.kill(port);
        for _ in 0..3 {
            c.tick(&probe, &mut api);
        }
        assert_eq!(c.global.current.as_deref(), Some("se-xhttp"));
        probe.revive(port);
        for _ in 0..2 {
            c.tick(&probe, &mut api); // alive_after=2
        }
        // возврат раньше backoff запрещён
        assert_eq!(c.global.current.as_deref(), Some("se-xhttp"));
        // сдвигаем время назад на backoff+
        c.set_last_switch(
            render::GLOBAL_BALANCER_TAG,
            Instant::now() - FallbackConfig::default().switch_backoff - Duration::from_secs(1),
        );
        c.set_last_switch("bal-se", Instant::now() - Duration::from_secs(91));
        let events = c.tick(&probe, &mut api);
        assert!(events
            .iter()
            .any(|e| e.reason == "recovery" && e.to.as_deref() == Some("se-reality")));
        assert_eq!(c.global.current.as_deref(), Some("se-reality"));
    }

    #[test]
    fn force_restricts_to_forced_path_only() {
        let mut st = state();
        st.exits[0].force = ForceMode::Xhttp;
        let mut c = FallbackController::new(&st, FallbackConfig::default()).unwrap();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        assert!(api.calls.contains(&"set bal-se se-xhttp".to_string()));
        // убиваем xhttp — единственный разрешённый: override остаётся на нём
        // (force сильнее очереди и без перерендера конфига), на reality не уходит.
        let port = c.balancers["bal-se"]
            .queue
            .iter()
            .find(|p| p.path.kind == PathKind::Xhttp)
            .unwrap()
            .path
            .socks_port;
        probe.kill(port);
        for _ in 0..3 {
            c.tick(&probe, &mut api);
        }
        assert_eq!(c.selections()["bal-se"].as_deref(), Some("se-xhttp"));
        assert!(!api
            .calls
            .iter()
            .any(|c| c.ends_with("se-reality") && c.starts_with("set bal-se")));
    }

    #[test]
    fn all_global_dead_releases_override() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        let ports: Vec<u16> = c.global.queue.iter().map(|p| p.path.socks_port).collect();
        for p in ports {
            probe.kill(p);
        }
        for _ in 0..3 {
            c.tick(&probe, &mut api);
        }
        assert_eq!(c.global.current, None);
        assert!(api.calls.contains(&"remove bal-auto".to_string()));
    }

    #[test]
    fn reconcile_is_time_based_not_tick_based() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        // сразу после старта сверка не нужна
        assert!(!c.reconcile_due(Instant::now()));
        // прошла минута — пора (выбор после рестарта xray вернётся за 60 с,
        // а не за 10 интервалов проб)
        c.set_last_reconcile(Instant::now() - RECONCILE_AFTER);
        assert!(c.reconcile_due(Instant::now()));
        // слот израсходован
        assert!(!c.reconcile_due(Instant::now()));
        api.calls.clear();
        c.reassert(&mut api);
        assert!(api.calls.contains(&"set bal-se se-reality".to_string()));
    }

    #[test]
    fn reassert_replays_current_selections() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        api.calls.clear();
        c.reassert(&mut api);
        assert_eq!(api.calls.len(), 2); // bal-se + bal-auto
        assert!(api.calls.iter().all(|c| c.contains("se-reality")));
    }

    /// Интеграция с реальным кодом пробы: фейковый SOCKS5 (port-0 bind)
    /// отдаёт 64 КБ тела — проба обязана вернуть true.
    ///
    /// В CI изредка падает мгновенно (не по таймауту) на первом же прогоне —
    /// флейк окружения, не воспроизводится локально. Поэтому до трёх попыток
    /// с новым слушателем, а причина отказа попадает в сообщение assert'а.
    #[test]
    fn socks_probe_happy_path_against_fake_server() {
        let probe = SocksHttpGetProbe {
            url: "http://speed.cloudflare.com/__down?bytes=65536".to_string(),
            timeout: Duration::from_secs(5),
            min_body_bytes: 60_000,
        };
        let mut last_error = String::new();
        for attempt in 1..=3 {
            let port = fake_socks_server();
            let outcome = probe.outcome(port);
            if outcome.alive {
                return;
            }
            last_error = format!(
                "попытка {attempt}: {:?} ({} мс)",
                outcome.error, outcome.elapsed_ms
            );
        }
        panic!("проба не прошла: {last_error}");
    }

    /// Фейковый SOCKS5 на 127.0.0.1: забирает приветствие и CONNECT, отдаёт
    /// HTTP-ответ с 64 КБ тела и закрывает запись. Возвращает порт.
    fn fake_socks_server() -> u16 {
        use std::io::Read;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Проба блокируется на каждом ответе — можно читать строго по шагам.
            let mut greeting = [0u8; 3];
            sock.read_exact(&mut greeting).unwrap();
            sock.write_all(&[5, 0]).unwrap();
            // CONNECT: ver,cmd,rsv,atyp,len + host + port (домен фикс. длины ниже).
            let mut head = [0u8; 5];
            sock.read_exact(&mut head).unwrap();
            let mut rest = vec![0u8; head[4] as usize + 2];
            sock.read_exact(&mut rest).unwrap();
            sock.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 80]).unwrap();
            let mut reader = std::io::BufReader::new(&mut sock);
            let mut got = Vec::new();
            // читаем GET до \r\n\r\n
            while !got.ends_with(b"\r\n\r\n") {
                let mut one = [0u8; 1];
                if reader.read(&mut one).unwrap_or(0) == 0 {
                    break;
                }
                got.push(one[0]);
            }
            drop(reader);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n");
            let _ = sock.write_all(&vec![b'x'; 65536]);
            // half-close: клиент дочитает тело и увидит EOF; ошибок записи не ловим
            let _ = sock.shutdown(std::net::Shutdown::Write);
        });
        port
    }

    #[test]
    fn url_split_defaults_port_and_keeps_path() {
        assert_eq!(
            split_http_url("http://speed.cloudflare.com/__down?bytes=65536").unwrap(),
            (
                "speed.cloudflare.com".to_string(),
                80,
                "/__down?bytes=65536".to_string()
            )
        );
        assert_eq!(split_http_url("http://h:81/x").unwrap().1, 81);
        assert!(split_http_url("https://h/x").is_none());
        assert!(split_http_url("http://:80/").is_none());
    }

    #[test]
    fn parses_probe_interval() {
        assert_eq!(parse_probe_interval("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_probe_interval(" 5m "), Some(Duration::from_secs(300)));
        assert_eq!(parse_probe_interval("45"), Some(Duration::from_secs(45)));
        assert_eq!(parse_probe_interval("bogus"), None);
    }

    /// Мок-пробы с длительностью и причиной отказа (для снимка состояния).
    #[derive(Default)]
    struct TimedProbe {
        dead: Rc<RefCell<Vec<u16>>>,
    }

    impl PathProbe for TimedProbe {
        fn alive(&self, socks_port: u16) -> bool {
            !self.dead.borrow().contains(&socks_port)
        }

        fn outcome(&self, socks_port: u16) -> ProbeOutcome {
            let alive = self.alive(socks_port);
            ProbeOutcome {
                alive,
                elapsed_ms: if alive { 42 } else { 7000 },
                error: if alive {
                    None
                } else {
                    Some("connection refused".to_string())
                },
            }
        }
    }

    #[test]
    fn snapshot_reports_streaks_timing_and_selection() {
        let mut c = controller();
        let probe = TimedProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        probe.dead.borrow_mut().push(10800);
        for _ in 0..DEFAULT_DEAD_AFTER {
            c.tick(&probe, &mut api);
        }
        let snap = c.snapshot(SystemTime::now());
        assert_eq!(snap.version, SNAPSHOT_VERSION);
        assert!(snap.ticks >= 4);
        let se = snap.exits.iter().find(|e| e.balancer == "bal-se").unwrap();
        assert_eq!(se.exit.as_deref(), Some("se"));
        assert_eq!(se.selection.as_deref(), Some("se-xhttp"));
        assert_eq!(se.force, ForceMode::Auto);
        let reality = se
            .paths
            .iter()
            .find(|p| p.kind == PathKind::Reality)
            .unwrap();
        assert!(!reality.alive);
        assert_eq!(reality.fail_streak, DEFAULT_DEAD_AFTER);
        assert_eq!(reality.last_probe_ms, Some(7000));
        assert_eq!(reality.last_error.as_deref(), Some("connection refused"));
        assert!(reality.last_probe_at_ms.is_some());
        let xhttp = se.paths.iter().find(|p| p.kind == PathKind::Xhttp).unwrap();
        assert!(xhttp.alive);
        assert_eq!(xhttp.ok_streak, 4);
        assert_eq!(xhttp.last_probe_ms, Some(42));
        assert_eq!(xhttp.socks_port, 10801);
        // событие переключения в кольце с причиной и отметкой
        let dead_event = snap
            .events
            .iter()
            .find(|e| e.balancer == "bal-se" && e.reason == "path-dead")
            .expect("событие path-dead в кольце");
        assert_eq!(dead_event.from.as_deref(), Some("se-reality"));
        assert_eq!(dead_event.to.as_deref(), Some("se-xhttp"));
        assert!(dead_event.at_ms > 0);
        assert!(snap.global.paths.iter().any(|p| p.tag == "se-reality"));
    }

    #[test]
    fn event_ring_is_bounded() {
        // Пороги 1/1 и нулевой backoff: переключения происходят каждый тик.
        let config = FallbackConfig {
            dead_after: 1,
            alive_after: 1,
            switch_backoff: Duration::ZERO,
        };
        let mut c = FallbackController::new(&state(), config).unwrap();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        for i in 0..40u16 {
            if i % 2 == 0 {
                probe.kill(10800);
            } else {
                probe.revive(10800);
            }
            c.tick(&probe, &mut api);
        }
        let snap = c.snapshot(SystemTime::now());
        assert_eq!(snap.events.len(), EVENT_RING);
        // кольцо держит самые свежие: у последних записей отметки не убывают
        assert!(snap.events.windows(2).all(|w| w[0].at_ms <= w[1].at_ms));
    }

    #[test]
    fn write_snapshot_is_atomic_with_private_modes() {
        let dir = std::env::temp_dir().join(format!("vpn-chain-snap-{}", std::process::id()));
        let path = dir.join("fallback-status.json");
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        write_snapshot(&path, &c.snapshot(SystemTime::now())).unwrap();
        // читается обратно тем же типом
        let body = std::fs::read_to_string(&path).unwrap();
        let parsed: Snapshot = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed.exits[0].balancer, "bal-se");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        // temp-файлов не осталось
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains(".tmp."))
            .collect();
        assert_eq!(leftovers, Vec::<String>::new());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn force_from_state_pins_path_without_re_render() {
        let mut c = controller();
        let probe = MockProbe::default();
        let mut api = MockApi::default();
        c.tick(&probe, &mut api);
        assert_eq!(c.selections()["bal-se"].as_deref(), Some("se-reality"));

        // force = xhttp без перерендера: контроллер обязан закрепить выход на xhttp
        let mut st = state();
        st.exits[0].force = ForceMode::Xhttp;
        c.sync_state(&st).unwrap();
        api.calls.clear();
        c.tick(&probe, &mut api);
        assert!(api.calls.contains(&"set bal-se se-xhttp".to_string()));
        assert_eq!(c.selections()["bal-se"].as_deref(), Some("se-xhttp"));

        // forced-путь умер — на reality выход не уходит (иначе force ничего не значит)
        probe.kill(10801);
        for _ in 0..DEFAULT_DEAD_AFTER {
            c.tick(&probe, &mut api);
        }
        assert_eq!(c.selections()["bal-se"].as_deref(), Some("se-xhttp"));
        assert!(c
            .snapshot(SystemTime::now())
            .exits
            .iter()
            .find(|e| e.balancer == "bal-se")
            .unwrap()
            .paths
            .iter()
            .any(|p| p.kind == PathKind::Xhttp && !p.alive));

        // снятие force возвращает управление очереди: живой reality снова кандидат
        st.exits[0].force = ForceMode::Auto;
        c.sync_state(&st).unwrap();
        api.calls.clear();
        c.tick(&probe, &mut api);
        assert!(api.calls.contains(&"set bal-se se-reality".to_string()));
        assert_eq!(c.selections()["bal-se"].as_deref(), Some("se-reality"));
    }

    #[test]
    fn sync_state_rejects_changed_probe_scheme() {
        let mut c = controller();
        let mut st = state();
        // путь исчез — схема проб изменилась, нужен перезапуск контроллера
        st.exits[0].xhttp = None;
        assert!(c.sync_state(&st).is_err());
        // исчез весь выход
        let mut st2 = state();
        st2.exits.clear();
        assert!(c.sync_state(&st2).is_err());
    }
}
