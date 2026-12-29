//! Управляющая панель русского входа (M9): состояние каналов и живой список
//! подключений. Панель — только читатель: статусы проб берутся из снимка
//! `vpn-chain fallback`, факты выбора — из `xray api` на loopback, направление
//! запросов — из access-лога Xray. Активных проб панель не делает (design D2:
//! лишние рукопожатия к одному SNI — грабля 7).
//!
//! Транспорт — серверный HTML + htmx: страница опрашивает фрагменты каждые
//! `panel.status_ttl_secs` секунд; статика впечатана в бинарь, CDN не нужен.

pub mod accesslog;
pub mod html;
pub mod server;
pub mod status;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;

use crate::awg_apply::SystemCommandRunner;
use crate::panel::accesslog::{AccessTailer, ConnRow};
use crate::panel::status::{PanelStatus, XrayApi, XrayCliApi};

/// Данные, которые отдаёт HTTP-слой (обновляются фоном по TTL).
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub status: PanelStatus,
    /// Копия кольца подключений (новые впереди).
    pub rows: Vec<ConnRow>,
    /// Сколько строк лога не распознано.
    pub skipped: u64,
    /// Сколько строк лога обработано всего.
    pub parsed: u64,
    /// Размер кольца (для подписи).
    pub capacity: usize,
    /// Носитель для форм force (CSRF-защита записей, design D10).
    pub nonce: String,
}

/// Разделяемое состояние панели.
#[derive(Clone)]
pub struct Shared {
    inner: Arc<Mutex<Option<Snapshot>>>,
    last_request: Arc<Mutex<Option<Instant>>>,
    nonce: Arc<String>,
}

impl Shared {
    fn new(nonce: String) -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            last_request: Arc::new(Mutex::new(None)),
            nonce: Arc::new(nonce),
        }
    }

    /// Текущий снимок (None — фон ещё не отработал).
    pub fn snapshot(&self) -> Option<Snapshot> {
        self.inner.lock().expect("замок снимка").clone()
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn set_snapshot(&self, snapshot: Snapshot) {
        *self.inner.lock().expect("замок снимка") = Some(snapshot);
    }

    /// Отметить входящий запрос (для ленивого обновления, plan_refresh).
    pub fn note_request(&self) {
        *self.last_request.lock().expect("замок запросов") = Some(Instant::now());
    }

    pub fn last_request(&self) -> Option<Instant> {
        *self.last_request.lock().expect("замок запросов")
    }

    /// Проверка носителя страницы для POST.
    pub fn check_nonce(&self, value: &str) -> bool {
        !value.is_empty() && value == self.nonce.as_str()
    }
}

/// Параметры запуска панели.
pub struct PanelOptions {
    /// Путь к `state.json`.
    pub state_path: PathBuf,
    /// Адрес прослушивания (только loopback, см. `resolve_bind`).
    pub bind: String,
    /// Бинарь xray для `xray api`.
    pub xray_bin: PathBuf,
    /// Адрес API xray.
    pub api: String,
    /// Явное разрешение слушать непустой/не-loopback адрес.
    pub allow_non_loopback: bool,
}

impl Default for PanelOptions {
    fn default() -> Self {
        Self {
            state_path: PathBuf::from("/etc/vpn-chain/state.json"),
            bind: "127.0.0.1:8787".to_string(),
            xray_bin: PathBuf::from("xray"),
            api: "127.0.0.1:10085".to_string(),
            allow_non_loopback: false,
        }
    }
}

/// Проверить адрес прослушивания: наружу — только с явного разрешения.
pub fn resolve_bind(bind: &str, allow_non_loopback: bool) -> Result<String, String> {
    let (host, port) = bind
        .rsplit_once(':')
        .ok_or_else(|| format!("адрес `{bind}` без порта"))?;
    if port.parse::<u16>().is_err() || port == "0" {
        return Err(format!("некорректный порт в адресе `{bind}`"));
    }
    // IPv6 в адресе пишется в скобках: [::1]:8787
    let bare = host
        .strip_prefix('[')
        .unwrap_or(host)
        .strip_suffix(']')
        .unwrap_or(host);
    let loopback = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        // localhost/пустой хост — тоже loopback по смыслу локального запуска
        Err(_) => bare.is_empty() || bare.eq_ignore_ascii_case("localhost"),
    };
    if !loopback && !allow_non_loopback {
        return Err(format!(
            "адрес `{bind}` не loopback: панель наружу запрещена (nginx + auth_basic, \
             design D9); для исключения нужен --allow-non-loopback"
        ));
    }
    Ok(bind.to_string())
}

/// Планировщик фонового обновления: обновлять ли сейчас и сколько спать.
#[derive(Debug, PartialEq, Eq)]
pub struct RefreshPlan {
    pub refresh: bool,
    pub sleep: Duration,
}

/// TTL — обычный интервал; после простоя (нет запросов дольше `idle`) редкие
/// обновления, чтобы открытая вкладка не крутила API вхолостую (design D4).
pub fn plan_refresh(
    now: Instant,
    last_request: Option<Instant>,
    last_update: Instant,
    ttl: Duration,
    idle: Duration,
) -> RefreshPlan {
    let idle_for = last_request.map(|at| now.duration_since(at));
    let sleeping = idle_for.is_some_and(|since| since > idle);
    if sleeping {
        // Кто-то вернулся — первый же запрос разбудит цикл (см. note_request):
        // спим коротко, чтобы не проспать обновление.
        return RefreshPlan {
            refresh: false,
            sleep: idle.min(Duration::from_secs(5)),
        };
    }
    if now.duration_since(last_update) < ttl {
        return RefreshPlan {
            refresh: false,
            sleep: Duration::from_millis(200),
        };
    }
    RefreshPlan {
        refresh: true,
        sleep: ttl,
    }
}

/// Один цикл обновления: источники → снимок. Выделено для тестов.
pub fn refresh_once(
    state_path: &Path,
    tailer: &mut AccessTailer,
    api: &mut dyn XrayApi,
    offset_secs: i64,
) -> anyhow::Result<Snapshot> {
    use crate::cli::load_state;

    let state = load_state(state_path).context("чтение состояния")?;
    tailer.poll();
    // Ротация по порогу размера (design D11): список живёт в кольце, файл — нет.
    let limit = state.panel.rotate_mib.saturating_mul(1024 * 1024);
    if limit > 0 && tailer.file_size() > limit {
        if let Err(error) = tailer.rotate(api) {
            eprintln!("panel: ротация access-лога: {error}");
        } else {
            tailer.poll();
        }
    }
    let status = status::collect(&state, api, accesslog::now_ms(), offset_secs);
    Ok(Snapshot {
        rows: tailer.ring.rows().into_iter().cloned().collect(),
        skipped: tailer.ring.skipped,
        parsed: tailer.ring.parsed,
        capacity: state.panel.ring_size,
        status,
        nonce: String::new(),
    })
}

/// Запуск панели: фоновый обновитель + HTTP-сервер (блокирует поток).
pub fn serve(opts: &PanelOptions) -> anyhow::Result<()> {
    use std::net::ToSocketAddrs;

    let bind = resolve_bind(&opts.bind, opts.allow_non_loopback).map_err(anyhow::Error::msg)?;
    let addr = bind
        .to_socket_addrs()
        .with_context(|| format!("адрес `{bind}`"))?
        .next()
        .ok_or_else(|| anyhow::anyhow!("адрес `{bind}` не разрешился"))?;

    let state_path = opts.state_path.clone();
    let state = crate::cli::load_state(&state_path).context("чтение состояния")?;
    let panel = state.panel.clone();
    if !panel.enabled {
        anyhow::bail!("панель выключена в состоянии (panel.enabled = false): включите через CLI");
    }

    let offset_secs = status::local_offset_secs(&SystemCommandRunner);
    let mut tailer = AccessTailer::new(panel.access_log.path.clone(), panel.ring_size);
    tailer.set_local_offset(offset_secs);
    let mut api = XrayCliApi {
        runner: SystemCommandRunner,
        xray_bin: opts.xray_bin.clone(),
        server: opts.api.clone(),
    };

    let shared = Shared::new(generate_nonce());
    let worker_shared = shared.clone();
    let worker_state = state_path.clone();
    let ttl = Duration::from_secs(panel.status_ttl_secs.max(1));
    let idle = Duration::from_secs(30);
    let force = server::ForceApplier {
        api: XrayCliApi {
            runner: SystemCommandRunner,
            xray_bin: opts.xray_bin.clone(),
            server: opts.api.clone(),
        },
        state_path: worker_state.clone(),
    };
    let worker_force = std::sync::Mutex::new(force);

    std::thread::spawn(move || {
        let mut last_update = Instant::now() - ttl;
        loop {
            let plan = plan_refresh(
                Instant::now(),
                worker_shared.last_request(),
                last_update,
                ttl,
                idle,
            );
            if !plan.refresh {
                std::thread::sleep(plan.sleep);
                continue;
            }
            match refresh_once(&worker_state, &mut tailer, &mut api, offset_secs) {
                Ok(mut snapshot) => {
                    snapshot.nonce = worker_shared.nonce().to_string();
                    worker_shared.set_snapshot(snapshot);
                }
                Err(error) => eprintln!("panel: обновление: {error:#}"),
            }
            last_update = Instant::now();
            std::thread::sleep(plan.sleep.min(Duration::from_secs(1)));
        }
    });

    let listener = tiny_http::Server::http(addr)
        .map_err(|e| anyhow::anyhow!("прослушивание `{bind}`: {e}"))?;
    eprintln!("panel: слушает http://{bind}/ (доступ через nginx с auth_basic)");
    server::run(&listener, &shared, &worker_force, &state_path)?;
    Ok(())
}

/// Случайный носитель страницы (32 hex) для защиты записывающих запросов.
fn generate_nonce() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 32;
    // xorshift64* — детерминированный перемешиватель без внешних крейтов:
    // носитель не криптографический секрет, а CSRF-маркер локальной панели.
    let mut x = seed | 1;
    let mut out = String::with_capacity(32);
    for _ in 0..4 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push_str(&format!("{:016x}", x));
    }
    out
}

use std::path::Path;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bind_must_be_loopback_without_explicit_override() {
        assert_eq!(
            resolve_bind("127.0.0.1:8787", false).unwrap(),
            "127.0.0.1:8787"
        );
        assert_eq!(
            resolve_bind("localhost:8787", false).unwrap(),
            "localhost:8787"
        );
        assert!(resolve_bind("0.0.0.0:8787", false).is_err());
        assert!(resolve_bind("192.0.2.5:8787", false).is_err());
        assert!(resolve_bind("0.0.0.0:8787", true).is_ok());
        // некорректные адреса
        assert!(resolve_bind("127.0.0.1", false).is_err());
        assert!(resolve_bind("127.0.0.1:0", false).is_err());
        assert!(resolve_bind("127.0.0.1:boom", false).is_err());
        // IPv6 loopback
        assert!(resolve_bind("[::1]:8787", false).is_ok());
    }

    #[test]
    fn refresh_respects_ttl_and_sleeps_when_idle() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(2);
        let idle = Duration::from_secs(30);

        // свежий запрос и устаревший снимок → обновляем
        let plan = plan_refresh(t0, Some(t0), t0 - ttl, ttl, idle);
        assert!(plan.refresh);

        // TTL не истёк → не обновляем, коротко спим
        let plan = plan_refresh(t0, Some(t0), t0, ttl, idle);
        assert!(!plan.refresh);
        assert_eq!(plan.sleep, Duration::from_millis(200));

        // нет запросов дольше idle → не обновляем, спим до пробуждения
        let plan = plan_refresh(t0, Some(t0 - Duration::from_secs(60)), t0 - ttl, ttl, idle);
        assert!(!plan.refresh);
        assert_eq!(plan.sleep, Duration::from_secs(5));

        // запросов вообще не было (стартап) — обновляем по TTL
        let plan = plan_refresh(t0, None, t0 - ttl, ttl, idle);
        assert!(plan.refresh);
    }

    #[test]
    fn shared_holds_snapshot_and_nonce() {
        let shared = Shared::new("deadbeef".to_string());
        assert!(shared.snapshot().is_none());
        assert!(shared.last_request().is_none());
        shared.note_request();
        assert!(shared.last_request().is_some());
        assert!(shared.check_nonce("deadbeef"));
        assert!(!shared.check_nonce(""));
        assert!(!shared.check_nonce("другой"));
    }

    #[test]
    fn nonce_looks_random_and_long() {
        let a = generate_nonce();
        let b = generate_nonce();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }
}
