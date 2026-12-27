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

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::awg_apply::CommandRunner;
use crate::render::{probe_plan, ProbePath};
use crate::state::{ForceMode, PathKind, State};

pub const DEFAULT_DEAD_AFTER: u32 = 3;
pub const DEFAULT_ALIVE_AFTER: u32 = 2;
pub const DEFAULT_SWITCH_BACKOFF: Duration = Duration::from_secs(90);
/// Через сколько тиков повторно выставить override (после рестарта xray они теряются).
pub const RECONCILE_EVERY_TICKS: u64 = 10;

/// Событие переключения для лога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub balancer: String,
    pub from: Option<String>,
    pub to: Option<String>,
    pub reason: &'static str,
}

/// Проба одного пути: true — путь жив (получено ~64 КБ данных).
pub trait PathProbe {
    fn alive(&self, socks_port: u16) -> bool;
}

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
        match self.try_probe(socks_port) {
            Ok(bytes) => bytes >= self.min_body_bytes,
            Err(_) => false,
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
}

#[derive(Debug)]
struct BalancerRt {
    queue: Vec<PathRt>,
    current: Option<String>,
    last_switch: Option<Instant>,
}

impl BalancerRt {
    fn target(&self) -> Option<&str> {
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
                    path: path.clone(),
                })
                .collect();
            balancers.insert(
                balancer.clone(),
                BalancerRt {
                    queue,
                    current: None,
                    last_switch: None,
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
                    path: path.clone(),
                })
                .collect(),
            current: None,
            last_switch: None,
        };
        Ok(Self {
            order,
            balancers,
            global,
            config,
            ticks: 0,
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
        let mut results: BTreeMap<u16, bool> = BTreeMap::new();
        for balancer in self.order.clone() {
            let rt = &self.balancers[&balancer];
            for p in &rt.queue {
                results
                    .entry(p.path.socks_port)
                    .or_insert_with_key(|port| probe.alive(*port));
            }
        }
        let update = |queue: &mut Vec<PathRt>, config: &FallbackConfig| {
            for p in queue {
                let alive = results[&p.path.socks_port];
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
            DefaultRoute, Entrance, Exit, ForceMode, Probes, RealityInbound, RealityPath, XhttpPath,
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
        // убиваем xhttp — единственный разрешённый: снимает override (fallback конфига),
        // на reality не уходит.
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
        assert!(api.calls.contains(&"remove bal-se".to_string()));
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
    #[test]
    fn socks_probe_happy_path_against_fake_server() {
        use std::io::Read;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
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
        let probe = SocksHttpGetProbe {
            url: "http://speed.cloudflare.com/__down?bytes=65536".to_string(),
            timeout: Duration::from_secs(5),
            min_body_bytes: 60_000,
        };
        assert!(probe.alive(port));
        server.join().unwrap();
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
}
