//! Парсер и тейлер access-лога Xray — источник бегущего списка подключений (M9).
//!
//! Формат строки проверен на живом pinned v26.11.9 (fixture
//! `tests/fixtures/access.log`):
//!
//! ```text
//! 2026/12/29 13:50:44.749495 from tcp:127.0.0.1:51201 accepted tcp:example.org:80 [in-socks -> direct]
//! 2026/12/29 13:50:44.981648 from tcp:127.0.0.1:51203 accepted tcp:blocked.test:80 [in-socks -> block]
//! 2026/12/29 13:49:49.485008 from tcp:127.0.0.1:51160 rejected  proxy/socks: invalid username or password
//! ```
//!
//! Префикс — Go-лог (`Ldate|Ltime|Lmicroseconds`), затем `from <src>
//! <accepted|rejected> <dst> [<inbound> <sep> <outbound>] [причина] [email: X]`
//! (`common/log/access.go`, detour — `app/dispatcher/default.go:492-501`).
//! Разделитель detour бывает `->`, `>>`, `==>` (balancer/pick-route) или тег
//! без inbound. Источник назначения бывает как `1.2.3.4:51123` (net.Addr), так
//! и `tcp:1.2.3.4:51123` (Destination) — зависит от инбаунда.
//!
//! Каждая строка `xray api …` тоже попадает в access-лог (`[api -> api]`),
//! поэтому строки api-инбаунда в список не попадают: иначе опрос панели забил
//! бы его своим шумом.

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Сколько байт хвоста прочитать при первом открытии файла.
pub const TAIL_FIRST_READ: u64 = 256 * 1024;

/// Разобранная строка access-лога.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessEntry {
    /// Метка времени строки, мс с эпохи Unix.
    pub at_ms: u64,
    /// Адрес источника, как в строке (может быть с префиксом `tcp:`).
    pub from: String,
    pub accepted: bool,
    /// Назначение: `tcp:example.org:80` / `udp:…`; пусто у части отказов.
    pub target: String,
    pub inbound: Option<String>,
    pub outbound: Option<String>,
    /// Причина отказа (текст xray).
    pub reason: Option<String>,
    pub email: Option<String>,
}

/// Запись бегущего списка: соединение, агрегированное по ключу.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnRow {
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    /// Сколько строк слилось в эту запись (UDP-сессии, переподключения).
    pub count: u64,
    pub from: String,
    pub target: String,
    pub inbound: Option<String>,
    pub outbound: Option<String>,
    pub accepted: bool,
    pub email: Option<String>,
}

impl ConnRow {
    /// Назначение без сетевого префикса (`tcp:example.org:80` → `example.org:80`).
    pub fn target_display(&self) -> String {
        match self.target.split_once(':') {
            Some((proto, rest)) if proto == "tcp" || proto == "udp" || proto == "ip" => {
                rest.to_string()
            }
            _ => self.target.clone(),
        }
    }

    /// Транспорт из префикса назначения: "tcp"/"udp"/"—".
    pub fn proto(&self) -> &'static str {
        match self.target.split_once(':') {
            Some(("tcp", _)) | Some(("udp", _)) => {
                if self.target.starts_with("udp:") {
                    "udp"
                } else {
                    "tcp"
                }
            }
            _ => "—",
        }
    }
}

/// Ключ агрегации: устройство (без эфемерного порта) + назначение + путь.
/// Порт в `from` у каждого соединения свой, поэтому ключ строится по IP:
/// иначе переподключения одного клиента заполняли бы список дублями.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RowKey {
    from: String,
    target: String,
    inbound: Option<String>,
    outbound: Option<String>,
    accepted: bool,
}

/// Кольцо последних подключений с дедупликацией повторов.
#[derive(Debug, Clone)]
pub struct ConnectionRing {
    capacity: usize,
    order: VecDeque<RowKey>,
    rows: HashMap<RowKey, ConnRow>,
    /// Сколько строк лога не распознано (индикатор на экране).
    pub skipped: u64,
    /// Сколько строк — пробы контроллера перебора (в список не попадают).
    pub probes: u64,
    /// Сколько всего строк обработано (включая api-шум).
    pub parsed: u64,
}

impl ConnectionRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            order: VecDeque::new(),
            rows: HashMap::new(),
            skipped: 0,
            probes: 0,
            parsed: 0,
        }
    }

    /// Добавить разобранную строку. Строки служебного api-инбаунда и пробы
    /// контроллера перебора учитываются в счётчиках, но в список не попадают:
    /// иначе опрос путей забивает ленту реальных подключений.
    pub fn push(&mut self, entry: &AccessEntry) {
        self.parsed += 1;
        if is_api_noise(entry) {
            return;
        }
        if is_probe(entry) {
            self.probes += 1;
            return;
        }
        let key = RowKey {
            from: source_host(&entry.from).to_string(),
            target: entry.target.clone(),
            inbound: entry.inbound.clone(),
            outbound: entry.outbound.clone(),
            accepted: entry.accepted,
        };
        match self.rows.get_mut(&key) {
            Some(row) => {
                row.count += 1;
                row.last_seen_ms = entry.at_ms;
                if entry.email.is_some() {
                    row.email = entry.email.clone();
                }
            }
            None => {
                self.rows.insert(
                    key.clone(),
                    ConnRow {
                        first_seen_ms: entry.at_ms,
                        last_seen_ms: entry.at_ms,
                        count: 1,
                        from: entry.from.clone(),
                        target: entry.target.clone(),
                        inbound: entry.inbound.clone(),
                        outbound: entry.outbound.clone(),
                        accepted: entry.accepted,
                        email: entry.email.clone(),
                    },
                );
                self.order.push_back(key);
                while self.order.len() > self.capacity {
                    if let Some(old) = self.order.pop_front() {
                        self.rows.remove(&old);
                    }
                }
            }
        }
    }

    /// Записи от новых к старым.
    /// Записи от новых к старым — по последней активности, а не по первому
    /// появлению: соединение с повторами должно оставаться наверху списка.
    pub fn rows(&self) -> Vec<&ConnRow> {
        let mut rows: Vec<&ConnRow> = self.order.iter().filter_map(|k| self.rows.get(k)).collect();
        rows.sort_by_key(|row| std::cmp::Reverse((row.last_seen_ms, row.first_seen_ms)));
        rows
    }

    pub fn len(&self) -> usize {
        self.order.len()
    }

    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Проба контроллера перебора: соединение ушло через пробный SOCKS-инбаунд
/// пути (`socks-<exit>-<вид>` — их рисует `render`), и ходит только для проб.
fn is_probe(entry: &AccessEntry) -> bool {
    entry
        .inbound
        .as_deref()
        .is_some_and(|tag| tag.starts_with("socks-"))
        || entry
            .outbound
            .as_deref()
            .is_some_and(|tag| tag.starts_with("socks-"))
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    fn entry(inbound: &str, at_ms: u64) -> AccessEntry {
        AccessEntry {
            at_ms,
            from: "tcp:198.51.100.9:40000".to_string(),
            accepted: true,
            target: "tcp:speed.cloudflare.com:443".to_string(),
            inbound: Some(inbound.to_string()),
            outbound: Some("se-reality".to_string()),
            reason: None,
            email: Some("user-2-reality".to_string()),
        }
    }

    /// Пробы контроллера перебора (SOCKS-инбаунды путей) не забивают ленту
    /// реальных подключений, но остаются видимым числом.
    #[test]
    fn probe_rows_counted_separately() {
        let mut ring = ConnectionRing::new(10);
        ring.push(&entry("socks-se-reality", 1_000));
        ring.push(&entry("socks-se-reality", 2_000));
        ring.push(&entry("reality-in", 3_000));
        assert_eq!(ring.parsed, 3);
        assert_eq!(ring.probes, 2);
        let rows = ring.rows();
        assert_eq!(rows.len(), 1, "проба попала в список подключений");
        assert_eq!(rows[0].inbound.as_deref(), Some("reality-in"));
    }
}

/// Шум от собственных вызовов API (`[api -> api]` и т.п.).
fn is_api_noise(entry: &AccessEntry) -> bool {
    entry.inbound.as_deref() == Some("api") || entry.outbound.as_deref() == Some("api")
}

/// Разобрать одну строку access-лога; `None` — не распознано.
/// `offset_secs` — смещение локального часового пояса (xray пишет локальное
/// время без указания зоны), переводит метку строки в настоящий epoch.
pub fn parse_line(line: &str, offset_secs: i64) -> Option<AccessEntry> {
    let line = line.trim_end_matches(['\n', '\r']);
    if line.is_empty() {
        return None;
    }
    // 1. Префикс времени: Go-лог пишет `YYYY/MM/DD HH:MM:SS.uuuuuu`
    // (Ldate|Ltime|Lmicroseconds); дефисный вариант тоже принимается.
    let (date, rest) = line.split_once(' ')?;
    let date = date.replace('/', "-");
    let date = date.as_str();
    let (clock, rest) = split_word(rest)?;
    let at_ms = checked_sub_signed_ms(local_ts_ms(date, clock)?, offset_secs)?;
    // 2. Ключевое слово `from`.
    let (word, rest) = split_word(rest)?;
    if word != "from" {
        return None;
    }
    // 3. Источник.
    let (from, rest) = split_word(rest)?;
    // 4. Статус.
    let (status, rest) = split_word(rest)?;
    let accepted = match status {
        "accepted" => true,
        "rejected" => false,
        _ => return None,
    };
    let rest = rest.trim_start();
    // 5. Detour-скобки: `[inbound -> outbound]` (разделители `->`, `>>`, `==>`).
    let (head, tail, detour) = split_detour(rest);
    let (inbound, outbound) = match detour {
        Some(body) => split_tags(body),
        None => (None, None),
    };
    // 6. Назначение: первый токен до скобок, если похож на адрес/цель.
    let (tok, after_tok) = split_word(head).unwrap_or(("", ""));
    let (target, head_rest) = if tok.is_empty() {
        (String::new(), head)
    } else if looks_like_target(tok) {
        (tok.to_string(), after_tok)
    } else {
        // токен — начало причины (например `proxy/socks: …`), не назначение
        (String::new(), head)
    };
    // 7. Причина: остаток до скобок (редко) + после скобок.
    let mut reason = String::new();
    for part in [head_rest, tail] {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if !reason.is_empty() {
            reason.push(' ');
        }
        reason.push_str(part);
    }
    // 8. Хвост ` email: <email>` (детектится и после обрезки пробелов).
    let mut email = None;
    if let Some((before, after)) = reason
        .strip_prefix("email: ")
        .map(|rest| ("", rest))
        .or_else(|| reason.rsplit_once(" email: "))
    {
        email = Some(after.trim().to_string());
        reason = before.trim().to_string();
    }
    Some(AccessEntry {
        at_ms,
        from: from.to_string(),
        accepted,
        target,
        inbound,
        outbound,
        reason: (!reason.is_empty()).then_some(reason),
        email,
    })
}

/// Отделить первое слово; возвращает (слово, остаток).
fn split_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    match s.find(char::is_whitespace) {
        Some(i) => Some((&s[..i], &s[i..])),
        None => Some((s, "")),
    }
}

/// Разделить `dst [in -> out] reason` на части.
fn split_detour(rest: &str) -> (&str, &str, Option<&str>) {
    let Some(open) = rest.find('[') else {
        return (rest, "", None);
    };
    let after = &rest[open + 1..];
    let Some(close) = after.find(']') else {
        // обрывок строки (письмо лога прервано) — считаем без detour
        return (rest, "", None);
    };
    (
        &rest[..open],
        // закрывающая скобка — на позиции open + close + 1
        &rest[(open + close + 2).min(rest.len())..],
        Some(&after[..close]),
    )
}

/// Разобрать detour: `in -> out`, `in >> out`, `in ==> out` или один тег.
fn split_tags(body: &str) -> (Option<String>, Option<String>) {
    let body = body.trim();
    if body.is_empty() {
        return (None, None);
    }
    for sep in [" ==>", " -> ", " >> ", "=>", "->", ">>"] {
        if let Some((a, b)) = body.split_once(sep) {
            let a = a.trim();
            let b = b.trim();
            if !a.is_empty() && !b.is_empty() {
                return (Some(a.to_string()), Some(b.to_string()));
            }
        }
    }
    (None, Some(body.to_string()))
}

/// Похож ли токен на назначение (`tcp:host:port`, `host:port`, `udp:1.2.3.4:53`).
fn looks_like_target(tok: &str) -> bool {
    if !tok.contains(':') {
        return false;
    }
    // Причины xray содержат пробелы и модули вида `proxy/socks:` — не цели.
    if tok.contains('/') {
        return false;
    }
    tok.starts_with("tcp:")
        || tok.starts_with("udp:")
        || tok.starts_with("ip:")
        || tok
            .rsplit(':')
            .next()
            .is_some_and(|port| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
}

/// `YYYY/MM/DD` (или дефисы) + `HH:MM:SS.uuuuuu` — локальное время xray → мс
/// при предположении, что зона — UTC (поправка вносится `offset_secs`).
fn local_ts_ms(date: &str, clock: &str) -> Option<u64> {
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    let mut t = clock.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let min: u64 = t.next()?.parse().ok()?;
    let sec_frac: &str = t.next()?;
    let (sec, micro) = match sec_frac.split_once('.') {
        Some((s, f)) => (
            s.parse::<u64>().ok()?,
            f.get(..6).unwrap_or(f).parse::<u64>().ok()?,
        ),
        None => (sec_frac.parse::<u64>().ok()?, 0),
    };
    // Алгоритм дней с эпохи Unix (days_from_civil), достаточно для 1970+.
    if !(1970..=2100).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
        || micro > 999_999
    {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some((days * 86_400 + (hour * 3600 + min * 60 + sec) as i64) as u64 * 1000 + micro / 1000)
}

/// Вычесть смещение зоны (может быть отрицательным).
fn checked_sub_signed_ms(ms: u64, offset_secs: i64) -> Option<u64> {
    let delta = offset_secs.saturating_mul(1000);
    if delta >= 0 {
        ms.checked_sub(delta as u64)
    } else {
        ms.checked_add(delta.unsigned_abs())
    }
}

/// Тейлер access-лога: читает прирост файла, следит за ротацией по inode.
#[derive(Debug)]
pub struct AccessTailer {
    path: PathBuf,
    file: Option<File>,
    offset: u64,
    inode: u64,
    pub ring: ConnectionRing,
    max_read_per_poll: u64,
    /// Смещение локальной зоны xray, сек (см. `parse_line`).
    offset_secs: i64,
}

impl AccessTailer {
    pub fn new(path: impl Into<PathBuf>, capacity: usize) -> Self {
        Self {
            path: path.into(),
            file: None,
            offset: 0,
            inode: 0,
            ring: ConnectionRing::new(capacity),
            max_read_per_poll: TAIL_FIRST_READ,
            offset_secs: 0,
        }
    }

    /// Задать смещение зоны (определяется один раз при старте панели).
    pub fn set_local_offset(&mut self, secs: i64) {
        self.offset_secs = secs;
    }

    /// Прочитать новые строки. Возвращает число обработанных строк.
    /// Отсутствующий файл — не ошибка: xray создаёт его при первом соединении.
    pub fn poll(&mut self) -> usize {
        let before = self.ring.parsed;
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(_) => return 0,
        };
        let inode = inode_of(&meta);
        let size = meta.len();
        // Ротация/truncate: файл другой или короче текущей позиции.
        if self.file.is_none() || (inode != 0 && inode != self.inode) || size < self.offset {
            self.open_and_seek(size);
        }
        if size - self.offset > self.max_read_per_poll {
            // Очень большой прирост: читаем только последние max_read_per_poll.
            self.offset = size - self.max_read_per_poll;
        }
        let Some(file) = self.file.as_mut() else {
            return 0;
        };
        let _ = file.seek(SeekFrom::Start(self.offset));
        let mut buf = String::new();
        if file.read_to_string(&mut buf).is_err() {
            // read_to_string падает на битых байтах (обрыв записи при ротации):
            // читаем до границы UTF-8 вручную
            let _ = file.seek(SeekFrom::Start(self.offset));
            let mut raw = Vec::new();
            let _ = file.take(self.max_read_per_poll).read_to_end(&mut raw);
            buf = String::from_utf8_lossy(&raw).into_owned();
            let complete = buf.rfind('\n').map(|i| i + 1).unwrap_or(0);
            self.offset += complete as u64;
            for raw in buf[..complete].lines() {
                self.push_line(raw);
            }
            return (self.ring.parsed - before) as usize;
        }
        // Последняя строка может быть незавершённой: продвигаем позицию только
        // до последнего перевода строки.
        let complete = buf.rfind('\n').map(|i| i + 1).unwrap_or(0);
        self.offset += complete as u64;
        for line in buf[..complete].lines() {
            self.push_line(line);
        }
        (self.ring.parsed - before) as usize
    }

    fn push_line(&mut self, raw: &str) {
        match parse_line(raw, self.offset_secs) {
            Some(entry) => self.ring.push(&entry),
            None => self.ring.skipped += 1,
        }
    }

    fn open_and_seek(&mut self, size: u64) {
        let Ok(mut file) = File::open(&self.path) else {
            self.file = None;
            self.offset = 0;
            self.inode = 0;
            return;
        };
        let inode = file
            .metadata()
            .ok()
            .map(|m| inode_of(&m))
            .unwrap_or_default();
        // При первом открытии читаем только хвост: файл мог набежать заранее.
        let start = size.saturating_sub(TAIL_FIRST_READ);
        if start > 0 && file.seek(SeekFrom::Start(start)).is_ok() {
            // не срезаем середину строки: сдвигаемся до следующего перевода
            let mut window = [0u8; 4096];
            let read = file.read(&mut window).unwrap_or(0);
            if let Some(pos) = window[..read].iter().position(|b| *b == b'\n') {
                let _ = file.seek(SeekFrom::Start(start + pos as u64 + 1));
            }
        }
        let offset = file.stream_position().unwrap_or(0);
        self.file = Some(file);
        self.inode = inode;
        self.offset = offset;
    }

    /// Текущий размер файла, байт.
    pub fn file_size(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Позиция чтения (тесты/диагностика).
    pub fn position(&self) -> u64 {
        self.offset
    }

    /// Ротация: переименовать файл → `xray api restartlogger` → удалить старый.
    /// Xray пересоздаёт access-лог и продолжает писать без рестарта процесса
    /// (проверено на pinned v26.11.9). Возвращает число удалённых байт.
    pub fn rotate(&mut self, api: &mut dyn crate::panel::status::XrayApi) -> Result<u64, String> {
        let rotated = self.path.with_extension("log.rot");
        let size = self.file_size();
        std::fs::rename(&self.path, &rotated)
            .map_err(|e| format!("перенос {}: {e}", self.path.display()))?;
        self.file = None;
        self.offset = 0;
        self.inode = 0;
        api.api(&["restartlogger"])?;
        let _ = std::fs::remove_file(&rotated);
        Ok(size)
    }
}

/// inode файла (unix); на прочих платформах 0 — тогда следим только по размеру.
fn inode_of(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

/// Миллисекунды с эпохи Unix (для отметок «сейчас»).
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// IP источника без порта: `tcp:10.0.0.1:51123` → `tcp:10.0.0.1`,
/// `10.0.0.1:51123` → `10.0.0.1`.
pub fn source_host(from: &str) -> &str {
    let Some((prefix, host)) = from.split_once(':') else {
        return from;
    };
    if matches!(prefix, "tcp" | "udp" | "ip") {
        // внутри префиксованной части тоже может быть порт
        return match host.rsplit_once(':') {
            Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => h,
            _ => host,
        };
    }
    match from.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) && !port.is_empty() => h,
        _ => from,
    }
}

/// Время суток `HH:MM:SS` из epoch-мс с учётом смещения зоны (для таблицы).
pub fn format_clock(ms: u64, offset_secs: i64) -> String {
    let secs = (ms as i64) / 1000 + offset_secs;
    let rem = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}", rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// Метка времени `YYYY-MM-DD HH:MM:SS` из epoch-мс с учётом смещения зоны.
pub fn format_hms(ms: u64, offset_secs: i64) -> String {
    let secs = (ms as i64) / 1000 + offset_secs;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Обратный к `local_ts_ms` пересчёт дней с эпохи в дату (Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Длительность в человекочитаемом виде: `45 с`, `12 м`, `3 ч`, `5 д`.
pub fn human_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs} с")
    } else if secs < 3600 {
        format!("{} м", secs / 60)
    } else if secs < 86_400 {
        format!("{} ч", secs / 3600)
    } else {
        format!("{} д", secs / 86_400)
    }
}

/// Форматировать возраст записи для человека: `12 с`, `4 м`, `2 ч`.
pub fn human_age(now_ms: u64, then_ms: u64) -> String {
    let secs = now_ms.saturating_sub(then_ms) / 1000;
    if secs < 60 {
        format!("{secs} с")
    } else if secs < 3600 {
        format!("{} м", secs / 60)
    } else {
        format!("{} ч", secs / 3600)
    }
}

/// Байты в человекочитаемый вид.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ"];
    if bytes < 1024 {
        return format!("{bytes} Б");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn fixture(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("фикстура {}: {e}", path.display()))
    }

    #[test]
    fn parses_real_fixture_lines() {
        let text = fixture("access.log");
        let entries: Vec<AccessEntry> = text.lines().filter_map(|l| parse_line(l, 0)).collect();
        assert_eq!(entries.len(), 10, "разобрано меньше строк, чем в фикстуре");

        // socks-инбаунд: источник с префиксом tcp:, цель — домен
        assert_eq!(entries[0].from, "tcp:127.0.0.1:52005");
        assert!(entries[0].accepted);
        assert_eq!(entries[0].target, "tcp:example.org:80");
        assert_eq!(entries[0].inbound.as_deref(), Some("in-socks"));
        assert_eq!(entries[0].outbound.as_deref(), Some("direct"));
        assert_eq!(entries[0].at_ms, 1_798_553_578_187);
        // слэши в дате Go-лога и дефисы читаются одинаково
        let dashed = parse_line(
            &fixture("access.log")
                .lines()
                .next()
                .unwrap()
                .replace('/', "-"),
            0,
        )
        .unwrap();
        assert_eq!(dashed.at_ms, entries[0].at_ms);

        // тег блокировки виден в detour
        assert_eq!(entries[1].outbound.as_deref(), Some("block"));
        // dokodemo-door: источник БЕЗ сетевого префикса (net.Addr), цель с tcp:
        assert_eq!(entries[2].from, "127.0.0.1:52008");
        assert_eq!(entries[2].target, "tcp:127.0.0.1:18080");
        // rejected: пустое назначение (две пробела в формате), причина целиком
        assert!(!entries[3].accepted);
        assert_eq!(entries[3].target, "");
        assert_eq!(
            entries[3].reason.as_deref(),
            Some("proxy/socks: invalid username or password")
        );
        assert_eq!(
            entries[7].reason.as_deref(),
            Some("proxy/socks: no matching auth method")
        );
        // повторная строка того же соединения (другой порт источника)
        assert_eq!(entries[5].target, "tcp:example.org:80");
        // после закрывающей скобки ничего не осталось: ложной причины нет
        assert_eq!(entries[0].reason, None);
        assert_eq!(entries[9].reason, None);
        // служебные api-строки распознаются (фильтрует кольцо)
        assert_eq!(entries[9].inbound.as_deref(), Some("api"));
        assert_eq!(entries[9].outbound.as_deref(), Some("api"));
    }

    /// Фикстура со живого русского входа (VLESS+Reality, тестовые SOCKS, api):
    /// парсер обязан съедать 100% строк реального входа.
    #[test]
    fn parses_real_entrance_fixture_completely() {
        let text = fixture("access-entrance.log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 6);
        let mut ring = ConnectionRing::new(50);
        for line in &lines {
            let entry = parse_line(line, 0).unwrap_or_else(|| panic!("не разобрано: {line}"));
            ring.push(&entry);
        }
        assert_eq!(ring.skipped, 0);
        assert_eq!(ring.parsed, 6);
        // api-шум отброшен, пробы контроллера (socks-*) считаются отдельно
        assert_eq!(ring.probes, 3);
        assert_eq!(ring.len(), 2);
        let rows = ring.rows();
        let figma = rows
            .iter()
            .find(|r| r.target == "tcp:www.figma.com:443")
            .unwrap();
        assert_eq!(figma.inbound.as_deref(), Some("reality-in"));
        assert_eq!(figma.outbound.as_deref(), Some("awg-fin-awg"));
        assert_eq!(figma.email.as_deref(), Some("user-1-reality"));
        assert!(ring
            .rows()
            .iter()
            .any(|r| r.outbound.as_deref() == Some("se-reality")));
        // fr-reality в этом логе ходил только через пробный socks-инбаунд —
        // в списке его быть не должно, но в разборе строка видна
        assert!(!ring
            .rows()
            .iter()
            .any(|r| r.outbound.as_deref() == Some("fr-reality")));
        assert!(lines
            .iter()
            .any(|line| line.contains("socks-fr-reality") && line.contains("fr-reality")));
    }

    #[test]
    fn parses_all_detour_forms_and_email() {
        let text = fixture("access-synthetic.log");
        let entries: Vec<AccessEntry> = text.lines().filter_map(|l| parse_line(l, 0)).collect();
        assert_eq!(entries.len(), 7);
        assert_eq!(entries[0].inbound.as_deref(), Some("reality-in"));
        assert_eq!(entries[0].outbound.as_deref(), Some("se-xhttp"));
        assert_eq!(entries[0].email.as_deref(), Some("user-1-reality"));
        assert_eq!(entries[1].outbound.as_deref(), Some("fr-reality"));
        // `==>` (balancer pick-route) и udp-цель
        assert_eq!(entries[2].inbound.as_deref(), Some("awg-tproxy"));
        assert_eq!(entries[2].outbound.as_deref(), Some("se-awg"));
        // rejected с назначением и причиной без скобок
        assert_eq!(entries[3].target, "tcp:evil.example.com:443");
        assert_eq!(entries[3].outbound, None);
        assert_eq!(entries[3].reason.as_deref(), Some("no matching rules"));
        // detour без inbound (goes to tag directly)
        assert_eq!(entries[4].inbound, None);
        assert_eq!(entries[4].outbound.as_deref(), Some("se-reality"));
        // прямой выход
        assert_eq!(entries[5].outbound.as_deref(), Some("direct"));
        // email с HTML-мусором остаётся данными, а не разметкой
        assert_eq!(
            entries[6].email.as_deref(),
            Some("<script>alert(1)</script>")
        );
    }

    #[test]
    fn local_offset_shifts_timestamp() {
        let line = "2026/12/29 14:00:00.000000 from 1.2.3.4:5 accepted tcp:a.test:443 [in -> out]";
        let utc = parse_line(line, 0).unwrap();
        let moscow = parse_line(line, 3 * 3600).unwrap();
        assert_eq!(utc.at_ms - moscow.at_ms, 3 * 3600 * 1000);
        assert_eq!(utc.at_ms, 1_798_552_800_000);
        let west = parse_line(line, -5 * 3600).unwrap();
        assert_eq!(west.at_ms - utc.at_ms, 5 * 3600 * 1000);
    }

    #[test]
    fn ignores_garbage_lines() {
        for line in [
            "",
            "совсем не лог",
            "2026-12-29 14:00:00.000000 to 1.2.3.4 accepted x",
            "2026-12-29 14:00:00.000000 from 1.2.3.4:5 maybe tcp:a:1 [i -> o]",
            "2026-13-45 99:99:99.000000 from 1.2.3.4:5 accepted tcp:a:1",
        ] {
            assert!(parse_line(line, 0).is_none(), "строка принята: {line:?}");
        }
    }

    #[test]
    fn ring_merges_repeats_and_drops_api_noise() {
        let text = fixture("access.log");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 10);
        let mut ring = ConnectionRing::new(300);
        for line in &lines {
            if let Some(entry) = parse_line(line, 0) {
                ring.push(&entry);
            }
        }
        assert_eq!(ring.parsed, 10);
        assert_eq!(ring.skipped, 0);
        // api-шум отброшен, повторы одного устройства с одинаковой целью слились
        assert_eq!(ring.len(), 4);
        let rows = ring.rows();
        let example = rows
            .iter()
            .find(|r| r.target == "tcp:example.org:80")
            .expect("example.org в списке");
        assert_eq!(example.count, 2);
        assert_eq!(example.first_seen_ms, 1_798_553_578_187);
        assert_eq!(example.last_seen_ms, 1_798_553_632_414);
        // ключ по устройству без эфемерного порта
        assert_eq!(source_host(&example.from), "127.0.0.1");
        assert!(example.from.ends_with(":52005"));
        let blocked = rows
            .iter()
            .find(|r| r.target == "tcp:blocked.test:80")
            .unwrap();
        assert_eq!(blocked.count, 2);
        let rejected = rows.iter().find(|r| !r.accepted).unwrap();
        assert_eq!(rejected.count, 3);
        assert_eq!(rejected.target, "");
        assert!(rows.iter().all(|r| r.outbound.as_deref() != Some("api")));
        // новые впереди: последняя не-сервисная строка — dokodemo
        assert_eq!(rows[0].target, "tcp:127.0.0.1:18080");
    }

    #[test]
    fn ring_evicts_oldest_over_capacity() {
        let mut ring = ConnectionRing::new(3);
        for i in 0..10u64 {
            let line = format!(
                "2026-12-29 14:00:0{i}.000000 from 10.0.0.{i}:1000 accepted tcp:host{i}.test:443 [in -> out]"
            );
            ring.push(&parse_line(&line, 0).unwrap());
        }
        assert_eq!(ring.len(), 3);
        let targets: Vec<&str> = ring.rows().iter().map(|r| r.target.as_str()).collect();
        assert_eq!(
            targets,
            vec![
                "tcp:host9.test:443",
                "tcp:host8.test:443",
                "tcp:host7.test:443"
            ]
        );
    }

    fn temp_file(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("vpn-chain-log-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("access.log")
    }

    const LINE_A: &str =
        "2026-12-29 14:00:00.000000 from 10.0.0.1:1000 accepted tcp:a.test:443 [in -> out]";
    const LINE_B: &str =
        "2026-12-29 14:00:01.000000 from 10.0.0.2:1001 accepted tcp:b.test:443 [in -> out]";
    const LINE_C: &str =
        "2026-12-29 14:00:02.000000 from 10.0.0.3:1002 accepted tcp:c.test:443 [in -> out]";

    #[test]
    fn tailer_reads_growth_incrementally() {
        let path = temp_file("tail");
        std::fs::write(&path, format!("{LINE_A}\n")).unwrap();
        let mut tailer = AccessTailer::new(&path, 100);
        assert_eq!(tailer.poll(), 1);
        // дописали строку — читаем только прирост
        append(&path, &format!("{LINE_B}\n"));
        assert_eq!(tailer.poll(), 1);
        assert_eq!(
            tailer.poll(),
            0,
            "повторный poll без изменений не читает строк"
        );
        assert_eq!(tailer.ring.len(), 2);
        // неполная строка (обрыв) не попадает в список и перечитывается позже
        append(
            &path,
            "2026-12-29 14:00:03.000000 from 10.0.0.4:1003 accepted tcp:d.t",
        );
        assert_eq!(tailer.poll(), 0);
        assert_eq!(tailer.ring.len(), 2);
        append(&path, "est:443 [in -> out]\n");
        assert_eq!(tailer.poll(), 1);
        assert_eq!(tailer.ring.len(), 3);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn tailer_follows_rotation_by_inode() {
        let path = temp_file("rotate");
        std::fs::write(&path, format!("{LINE_A}\n")).unwrap();
        let mut tailer = AccessTailer::new(&path, 100);
        tailer.poll();

        /// Мок API: фиксирует вызовы и воссоздаёт лог, как это делает xray
        /// после `restartlogger`.
        struct FakeApi {
            path: PathBuf,
            calls: Vec<Vec<String>>,
        }
        impl crate::panel::status::XrayApi for FakeApi {
            fn api(&mut self, args: &[&str]) -> Result<String, String> {
                self.calls
                    .push(args.iter().map(|a| a.to_string()).collect());
                std::fs::write(&self.path, b"").unwrap();
                Ok("{}".to_string())
            }
        }
        let mut api = FakeApi {
            path: path.clone(),
            calls: Vec::new(),
        };
        let removed = tailer.rotate(&mut api).unwrap();
        assert!(removed > 0);
        assert_eq!(api.calls, vec![vec!["restartlogger".to_string()]]);
        // старый файл удалён, новый открыт заново
        assert!(!path.with_extension("log.rot").exists());
        append(&path, &format!("{LINE_C}\n"));
        assert_eq!(tailer.poll(), 1);
        assert_eq!(tailer.ring.len(), 2);
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
    }

    #[test]
    fn missing_log_file_is_not_an_error() {
        let dir = std::env::temp_dir().join(format!("vpn-chain-nolog-{}", std::process::id()));
        let mut tailer = AccessTailer::new(dir.join("access.log"), 10);
        assert_eq!(tailer.poll(), 0);
        assert_eq!(tailer.file_size(), 0);
        assert!(tailer.ring.is_empty());
    }

    #[test]
    fn formats_time_age_and_bytes() {
        assert_eq!(format_hms(1_798_552_141_505, 0), "2026-12-29 13:49:01");
        assert_eq!(
            format_hms(1_798_552_141_505, 3 * 3600),
            "2026-12-29 16:49:01"
        );
        assert_eq!(human_age(60_000, 0), "1 м");
        assert_eq!(human_age(3_700_000, 0), "1 ч");
        assert_eq!(human_bytes(900), "900 Б");
        assert_eq!(human_bytes(2048), "2.0 КиБ");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 МиБ");
        assert_eq!(human_duration(45), "45 с");
        assert_eq!(human_duration(7200), "2 ч");
    }

    fn append(path: &Path, text: &str) {
        use std::fs::OpenOptions;
        let mut file = OpenOptions::new().append(true).open(path).unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }
}
