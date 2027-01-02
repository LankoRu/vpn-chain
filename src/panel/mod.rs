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

/// Данные, которые отдаёт HTTP-слой: статус каналов (дорогой, обновляется
/// потоком `xray api`) и список подключений (дешёвый, поток тейлинга лога).
/// Разные темпы — чтобы форки xray не задерживали бегущий список.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub status: PanelStatus,
    /// Копия кольца подключений (новые впереди).
    pub rows: Vec<ConnRow>,
    /// Сколько строк лога не распознано.
    pub skipped: u64,
    /// Сколько строк — пробы контроллера перебора (скрыты из списка).
    pub probes: u64,
    /// Сколько строк лога обработано всего.
    pub parsed: u64,
    /// Размер кольца (для подписи).
    pub capacity: usize,
    /// Носитель для форм force (CSRF-защита записей, design D10).
    pub nonce: String,
}

/// Кэш списка подключений (пишет только поток тейлинга).
#[derive(Debug, Clone, Default)]
pub struct RowsCache {
    pub rows: Vec<ConnRow>,
    pub skipped: u64,
    pub probes: u64,
    pub parsed: u64,
    pub capacity: usize,
}

/// Разделяемое состояние панели.
#[derive(Clone)]
pub struct Shared {
    status: Arc<Mutex<Option<PanelStatus>>>,
    rows: Arc<Mutex<RowsCache>>,
    last_request: Arc<Mutex<Option<Instant>>>,
    wake: Arc<Mutex<Instant>>,
    dirty: Arc<std::sync::atomic::AtomicBool>,
    nonce: Arc<String>,
    /// Успешные операции над пользователями, не применённые к живому входу.
    pending_ops: Arc<std::sync::atomic::AtomicUsize>,
    /// Конфиг на диске расходится с состоянием (проверка при старте).
    divergent: Arc<std::sync::atomic::AtomicBool>,
    /// Применение идёт (защита от двойного нажатия и параллельных).
    applying: Arc<std::sync::atomic::AtomicBool>,
    /// Описания неприменённых изменений (m11): newest вниз, кап по размеру.
    /// Живёт в памяти панели: после рестарта список пуст (остаётся общий
    /// признак divergent), первая же операция снова его наполняет.
    pending_journal: Arc<Mutex<Vec<String>>>,
}

impl Shared {
    fn new(nonce: String) -> Self {
        Self {
            status: Arc::new(Mutex::new(None)),
            rows: Arc::new(Mutex::new(RowsCache::default())),
            last_request: Arc::new(Mutex::new(None)),
            wake: Arc::new(Mutex::new(Instant::now())),
            dirty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            nonce: Arc::new(nonce),
            pending_ops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            divergent: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            applying: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            pending_journal: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Отметить успешную операцию над пользователем (конфиг ещё не меняли).
    pub fn note_user_op(&self) {
        self.pending_ops
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Добавить пункт в журнал неприменённых изменений ( newest в начало).
    pub fn note_pending(&self, text: &str) {
        let mut journal = self.pending_journal.lock().expect("замок журнала");
        journal.insert(0, text.to_string());
        journal.truncate(50);
    }

    /// Текущий журнал неприменённых изменений.
    #[must_use]
    pub fn pending_journal(&self) -> Vec<String> {
        self.pending_journal.lock().expect("замок журнала").clone()
    }

    /// Пометить, что конфиг на диске не соответствует состоянию.
    pub fn set_divergent(&self, value: bool) {
        self.divergent
            .store(value, std::sync::atomic::Ordering::Relaxed);
    }

    /// Сколько изменений пользователей ожидают применения (None — применение
    /// из панели не настроено, показывать баннер нечего).
    #[must_use]
    pub fn pending_ops(&self, apply_enabled: bool) -> Option<usize> {
        if !apply_enabled {
            return None;
        }
        let ops = self.pending_ops.load(std::sync::atomic::Ordering::Relaxed);
        let divergent = self.divergent.load(std::sync::atomic::Ordering::Relaxed) as usize;
        Some(ops.max(divergent))
    }

    /// Применение уже выполняется другим запросом.
    #[must_use]
    pub fn try_begin_apply(&self) -> bool {
        !self
            .applying
            .swap(true, std::sync::atomic::Ordering::SeqCst)
    }

    /// Завершить применение (успех — сбросить признак, отказ — оставить).
    pub fn end_apply(&self, applied: bool) {
        self.applying
            .store(false, std::sync::atomic::Ordering::SeqCst);
        if applied {
            self.pending_ops
                .store(0, std::sync::atomic::Ordering::Relaxed);
            self.set_divergent(false);
            self.pending_journal.lock().expect("замок журнала").clear();
        }
    }

    /// Текущий снимок: статус + строки (None — фон ещё не отработал статус).
    pub fn snapshot(&self) -> Option<Snapshot> {
        let status = self.status.lock().expect("замок статуса").clone()?;
        let rows = self.rows.lock().expect("замок строк").clone();
        Some(Snapshot {
            status,
            rows: rows.rows,
            skipped: rows.skipped,
            probes: rows.probes,
            parsed: rows.parsed,
            capacity: rows.capacity,
            nonce: String::new(),
        })
    }

    /// Положить свежий статус каналов (дорогой путь).
    pub fn set_status(&self, status: PanelStatus) {
        *self.status.lock().expect("замок статуса") = Some(status);
    }

    /// Положить свежий список подключений (дешёвый путь, без `xray api`).
    pub fn set_rows(
        &self,
        rows: Vec<ConnRow>,
        skipped: u64,
        probes: u64,
        parsed: u64,
        capacity: usize,
    ) {
        *self.rows.lock().expect("замок строк") = RowsCache {
            rows,
            skipped,
            probes,
            parsed,
            capacity,
        };
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Отметить входящий запрос: для ленивого обновления и пробуждения
    /// медленного потока (возврат к вкладке не должен ждать интервал простоя).
    pub fn note_request(&self) {
        let now = Instant::now();
        *self.last_request.lock().expect("замок запросов") = Some(now);
        *self.wake.lock().expect("замок пробуждения") = now;
    }

    /// Момент последнего входящего запроса (None — их ещё не было).
    pub fn last_request(&self) -> Option<Instant> {
        *self.last_request.lock().expect("замок запросов")
    }

    /// Момент последнего пробуждения (для теста и диагностики).
    pub fn wake_at(&self) -> Instant {
        *self.wake.lock().expect("замок пробуждения")
    }

    /// Попросить медленный поток пересобрать статус немедленно (смена force).
    pub fn mark_dirty(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Забрать запрос немедленного обновления (сбрасывает флаг).
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, std::sync::atomic::Ordering::Relaxed)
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
    /// Путь к `lists.json`: из него панель перерендеривает routing при
    /// изменении пинов (живая замена через `xray api adrules`).
    pub lists_path: PathBuf,
    /// Путь xray-конфига для кнопки «Применить» на вкладке «Пользователи».
    /// `None` — применение из панели выключено, вкладка меняет только состояние.
    pub apply_config: Option<PathBuf>,
    /// Systemd-юнит xray для рестарта при применении.
    pub apply_unit: String,
    /// Основа публичного URL подписки (`https://домен/ПРЕФИКС`); без неё
    /// панель показывает путь `/sub/<token>` без домена.
    pub sub_base: Option<String>,
}

impl Default for PanelOptions {
    fn default() -> Self {
        Self {
            state_path: PathBuf::from("/etc/vpn-chain/state.json"),
            bind: "127.0.0.1:8787".to_string(),
            xray_bin: PathBuf::from("xray"),
            api: "127.0.0.1:10085".to_string(),
            allow_non_loopback: false,
            lists_path: PathBuf::from("/etc/vpn-chain/lists.json"),
            apply_config: None,
            apply_unit: "xray".to_string(),
            sub_base: None,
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

/// Планировщик фонового цикла: два темпа — быстрый (хвост access-лога) и
/// медленный (снимок состояния + `xray api`). Форки `xray api` не должны
/// тормозить бегущий список, а список — ждать тяжёлого снимка.
#[derive(Debug, PartialEq, Eq)]
pub struct WorkerPlan {
    pub fast: bool,
    pub slow: bool,
    pub sleep: Duration,
}

/// `fast_every` — как часто читать хвост лога; `slow_ttl` — как часто собирать
/// дорогой снимок; после простоя дольше `idle` дорогой снимок не обновляется,
/// пока не вернутся запросы (design D4).
pub fn plan_worker(
    now: Instant,
    last_request: Option<Instant>,
    last_fast: Instant,
    last_slow: Instant,
    fast_every: Duration,
    slow_ttl: Duration,
    idle: Duration,
) -> WorkerPlan {
    let idle_for = last_request.map(|at| now.duration_since(at));
    let sleeping = idle_for.is_some_and(|since| since > idle);
    let fast = !sleeping && now.duration_since(last_fast) >= fast_every;
    let slow = !sleeping && now.duration_since(last_slow) >= slow_ttl;
    let sleep = if fast || slow {
        Duration::from_millis(0)
    } else {
        // короткий шаг: просыпаемся по новому запросу, а не досыпаем интервал
        Duration::from_millis(200)
    };
    WorkerPlan { fast, slow, sleep }
}

/// Запуск панели: два фоновых потока + HTTP-сервер (блокирует поток).
///
/// Быстрый поток читает хвост access-лога (~0,5 с) — от него зависит
/// «бегущий» список. Медленный поток собирает статус каналов: там форки
/// `xray api` (на слабом входе ~1 с), и они не должны тормозить список.
pub fn serve(opts: &PanelOptions) -> anyhow::Result<()> {
    use std::net::ToSocketAddrs;
    use std::sync::Mutex as StdMutex;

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
    let tailer = Arc::new(StdMutex::new(AccessTailer::new(
        panel.access_log.path.clone(),
        panel.ring_size,
    )));
    tailer
        .lock()
        .expect("замок тейлера")
        .set_local_offset(offset_secs);

    let shared = Shared::new(generate_nonce());
    let slow_api = XrayCliApi {
        runner: SystemCommandRunner,
        xray_bin: opts.xray_bin.clone(),
        server: opts.api.clone(),
    };
    let fast_api = XrayCliApi {
        runner: SystemCommandRunner,
        xray_bin: opts.xray_bin.clone(),
        server: opts.api.clone(),
    };
    let force = server::ForceApplier {
        api: XrayCliApi {
            runner: SystemCommandRunner,
            xray_bin: opts.xray_bin.clone(),
            server: opts.api.clone(),
        },
        state_path: state_path.clone(),
        lists_path: opts.lists_path.clone(),
    };
    let worker_force = StdMutex::new(force);

    // Вкладка «Пользователи»: применение конфига возможно, если оператор явно
    // указал --config (иначе панель меняет только состояние).
    let users_ctx = opts.apply_config.as_ref().map(|config| server::UsersCtx {
        apply: Some(server::ApplyDeps {
            lists_path: opts.lists_path.clone(),
            config: config.clone(),
            unit: opts.apply_unit.clone(),
            xray_bin: opts.xray_bin.clone(),
            validators: Arc::new(crate::cli::SystemValidatorProvider),
            restarters: Arc::new(crate::cli::SystemRestarterProvider),
            runner: Arc::new(SystemCommandRunner),
        }),
        sub_base: opts.sub_base.clone(),
    });
    if let Some(ctx) = users_ctx.as_ref() {
        // Расхождение конфига на диске с состоянием (правки были сделаны в CLI) — тоже
        // «не применено»: иначе панель обещала бы актуальный вход.
        let divergent = match (
            crate::cli::load_lists(Some(&ctx.apply.as_ref().expect("deps").lists_path)),
            std::fs::read_to_string(&ctx.apply.as_ref().expect("deps").config),
        ) {
            (Ok(lists), Ok(on_disk)) => match crate::render::render(&state, &lists) {
                Ok(rendered) => !server::config_matches(&rendered, &on_disk),
                Err(_) => true,
            },
            _ => true,
        };
        shared.set_divergent(divergent);
    }

    // --- быстрый поток: хвост access-лога
    {
        let tailer = Arc::clone(&tailer);
        let shared = shared.clone();
        let rotate_limit = panel.rotate_mib.saturating_mul(1024 * 1024);
        let capacity = panel.ring_size;
        std::thread::spawn(move || {
            let mut api = fast_api;
            loop {
                {
                    let mut guard = tailer.lock().expect("замок тейлера");
                    poll_rows(&mut guard, &mut api, rotate_limit);
                    shared.set_rows(
                        guard.ring.rows().into_iter().cloned().collect(),
                        guard.ring.skipped,
                        guard.ring.probes,
                        guard.ring.parsed,
                        capacity,
                    );
                }
                std::thread::sleep(Duration::from_millis(400));
            }
        });
    }

    // --- медленный поток: состояние + снимок перебора + xray api
    {
        let shared = shared.clone();
        let path = state_path.clone();
        std::thread::spawn(move || {
            let mut api = slow_api;
            let ttl = Duration::from_secs(panel.status_ttl_secs.max(1));
            let idle = Duration::from_secs(30);
            let mut last_slow = Instant::now() - ttl;
            loop {
                let due = plan_worker(
                    Instant::now(),
                    shared.last_request(),
                    last_slow,
                    last_slow,
                    ttl,
                    ttl,
                    idle,
                )
                .slow
                    || shared.take_dirty();
                if due {
                    match refresh_full(&path, &tailer, &mut api, offset_secs) {
                        Ok(status) => shared.set_status(status),
                        Err(error) => eprintln!("panel: обновление статуса: {error:#}"),
                    }
                    last_slow = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
    }

    let listener = tiny_http::Server::http(addr)
        .map_err(|e| anyhow::anyhow!("прослушивание `{bind}`: {e}"))?;
    eprintln!("panel: слушает http://{bind}/ (доступ через nginx с auth_basic)");
    let empty_ctx = server::UsersCtx::default();
    server::run(
        &listener,
        &shared,
        &worker_force,
        &state_path,
        users_ctx.as_ref().unwrap_or(&empty_ctx),
    )?;
    Ok(())
}

/// Быстрый шаг: прочитать хвост access-лога в кольцо. Ротацию вызывает только
/// при переполнении файла (дорогой `xray api restartlogger`).
pub fn poll_rows(tailer: &mut AccessTailer, api: &mut dyn XrayApi, rotate_limit: u64) -> usize {
    let read = tailer.poll();
    if rotate_limit > 0 && tailer.file_size() > rotate_limit {
        if let Err(error) = tailer.rotate(api) {
            eprintln!("panel: ротация access-лога: {error}");
        } else {
            tailer.poll();
        }
    }
    read
}

/// Медленный цикл: состояние + снимок перебора + `xray api`. Тейлер берётся на
/// время чтения файла лога, чтобы не держать блокировку во время форков.
pub fn refresh_full(
    state_path: &Path,
    tailer: &std::sync::Mutex<AccessTailer>,
    api: &mut dyn XrayApi,
    offset_secs: i64,
) -> anyhow::Result<PanelStatus> {
    use crate::cli::load_state;

    let state = load_state(state_path).context("чтение состояния")?;
    let status = status::collect(&state, api, accesslog::now_ms(), offset_secs);
    // список обновляет быстрый поток; здесь только подчитываем хвост, чтобы
    // `panel snapshot` и первый ответ были полными
    if let Ok(mut guard) = tailer.lock() {
        guard.poll();
    }
    Ok(status)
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
    fn worker_plans_two_cadences() {
        let t0 = Instant::now();
        let fast = Duration::from_millis(700);
        let slow = Duration::from_secs(2);
        let idle = Duration::from_secs(30);

        // оба устарели → оба обновления
        let plan = plan_worker(t0, Some(t0), t0 - fast, t0 - slow, fast, slow, idle);
        assert!(plan.fast && plan.slow);

        // только хвост лога (api ещё свежий) — дешёвый путь
        let plan = plan_worker(t0, Some(t0), t0 - fast, t0, fast, slow, idle);
        assert!(plan.fast && !plan.slow);

        // оба свежих → короткая пауза, не досыпаем интервал
        let plan = plan_worker(t0, Some(t0), t0, t0, fast, slow, idle);
        assert!(!plan.fast && !plan.slow);
        assert_eq!(plan.sleep, Duration::from_millis(200));

        // простой дольше idle → не крутим API вхолостую
        let plan = plan_worker(
            t0,
            Some(t0 - Duration::from_secs(60)),
            t0 - fast,
            t0 - slow,
            fast,
            slow,
            idle,
        );
        assert!(!plan.fast && !plan.slow);

        // запросов не было вовсе (стартап) → обновляемся
        let plan = plan_worker(t0, None, t0 - fast, t0 - slow, fast, slow, idle);
        assert!(plan.fast && plan.slow);
    }

    #[test]
    fn shared_holds_snapshot_and_nonce() {
        let shared = Shared::new("deadbeef".to_string());
        assert!(shared.snapshot().is_none());
        assert!(shared.last_request().is_none());
        assert!(!shared.take_dirty());
        shared.note_request();
        assert!(shared.last_request().is_some());
        // note_request будит воркер: момент пробуждения не в прошлом
        assert!(shared.wake_at() <= Instant::now());
        shared.mark_dirty();
        assert!(shared.take_dirty());
        assert!(!shared.take_dirty(), "флаг должен сбрасываться");
        assert!(shared.check_nonce("deadbeef"));
        assert!(!shared.check_nonce(""));
        assert!(!shared.check_nonce("другой"));
    }

    /// Статус каналов и список подключений живут в разных кэшах: быстрый
    /// поток обновляет список, даже когда тяжёлый снимок ещё не готов.
    #[test]
    fn rows_update_without_status_and_vice_versa() {
        let shared = Shared::new("n".to_string());
        // без статуса снимка нет — страница отдаёт заглушку
        assert!(shared.snapshot().is_none());
        // список кладётся независимо
        let row = ConnRow {
            at_ms: 20,
            from: "192.0.2.1:1000".to_string(),
            target: "tcp:a.test:443".to_string(),
            inbound: Some("reality-in".to_string()),
            outbound: Some("se-reality".to_string()),
            accepted: true,
            email: None,
        };
        shared.set_rows(vec![row.clone()], 1, 0, 9, 300);
        assert!(
            shared.snapshot().is_none(),
            "без статуса снимок не собирается"
        );
        // статус появляется — строки уже на месте
        let mut status = PanelStatus::empty_for_test();
        status.generated_at_ms = 12345;
        shared.set_status(status.clone());
        let snapshot = shared.snapshot().expect("снимок собран");
        assert_eq!(snapshot.rows.len(), 1);
        assert_eq!(snapshot.rows[0], row);
        assert_eq!(snapshot.skipped, 1);
        assert_eq!(snapshot.parsed, 9);
        assert_eq!(snapshot.capacity, 300);
        assert_eq!(snapshot.status.generated_at_ms, 12345);
        // быстрое обновление списка не трогает статус
        shared.set_rows(vec![row.clone(), row], 2, 0, 20, 300);
        let again = shared.snapshot().unwrap();
        assert_eq!(again.rows.len(), 2);
        assert_eq!(again.status.generated_at_ms, 12345);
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
