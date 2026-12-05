//! Загрузка, валидация и атомарное обновление списков блокировок и RU-сегмента
//! (list-updates, design M2 D1–D6).
//!
//! Источники — публичные списки antifilter/community.antifilter, itdoginfo и
//! Loyalsoldier. Сеть абстрагирована трейтом [`Fetcher`]: в бою — [`UreqFetcher`],
//! в тестах — мок без реальных запросов. Собранные списки пишутся в `lists.json`
//! (контракт [`crate::render::Lists`]) и `meta.json` атомарно (temp+rename).
//!
//! При сбое загрузки или валидации существующие `lists.json`/`meta.json` не
//! затрагиваются: сначала скачиваются и проверяются ВСЕ источники, и только
//! затем выполняется запись.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::apply::{apply, ApplyError, ApplyOutcome, ConfigValidator, ServiceRestarter};
use crate::render::Lists;
use crate::state::State;

/// Минимальные пороги числа записей на источник (design D2): защита от
/// пустого или обрезанного ответа. Значения — константы, не конфиг.
pub const MIN_IP_RECORDS: usize = 10_000;
pub const MIN_SUBNET_RECORDS: usize = 10;
pub const MIN_COMMUNITY_RECORDS: usize = 100;
pub const MIN_DOMAINS_RECORDS: usize = 100;
pub const MIN_INSIDE_RECORDS: usize = 100;
pub const MIN_OUTSIDE_RECORDS: usize = 10;
pub const MIN_SERVICE_RECORDS: usize = 1;

const IP_URL: &str = "https://antifilter.download/list/ip.lst";
const SUBNET_URL: &str = "https://antifilter.download/list/subnet.lst";
const COMMUNITY_URL: &str = "https://community.antifilter.download/list/community.lst";
const DOMAINS_URL: &str = "https://community.antifilter.download/list/domains.lst";
const INSIDE_URL: &str =
    "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/inside-raw.lst";
const OUTSIDE_URL: &str =
    "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Russia/outside-raw.lst";
const GEODATA_BASE: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download";
const GEODATA_FILES: [&str; 2] = ["geosite.dat", "geoip.dat"];

/// Куда попадают записи источника.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTarget {
    /// Подсети блокировок → через цепочку.
    BlockedSubnets,
    /// Заблокированные домены → через цепочку.
    BlockedDomains,
    /// RU-сервисы с геоблоком → напрямую.
    RuDomains,
}

/// Описание источника списка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub name: &'static str,
    pub url: &'static str,
    pub target: SourceTarget,
    pub min_records: usize,
}

/// Доверенные источники и маппинг в [`Lists`] (design D1).
pub fn default_sources() -> &'static [Source] {
    static SOURCES: [Source; 13] = [
        Source {
            name: "antifilter-ip",
            url: IP_URL,
            target: SourceTarget::BlockedSubnets,
            min_records: MIN_IP_RECORDS,
        },
        Source {
            name: "antifilter-subnet",
            url: SUBNET_URL,
            target: SourceTarget::BlockedSubnets,
            min_records: MIN_SUBNET_RECORDS,
        },
        Source {
            name: "community",
            url: COMMUNITY_URL,
            target: SourceTarget::BlockedSubnets,
            min_records: MIN_COMMUNITY_RECORDS,
        },
        Source {
            name: "domains",
            url: DOMAINS_URL,
            target: SourceTarget::BlockedDomains,
            min_records: MIN_DOMAINS_RECORDS,
        },
        Source {
            name: "itdoginfo-inside",
            url: INSIDE_URL,
            target: SourceTarget::BlockedDomains,
            min_records: MIN_INSIDE_RECORDS,
        },
        Source {
            name: "itdoginfo-outside",
            url: OUTSIDE_URL,
            target: SourceTarget::RuDomains,
            min_records: MIN_OUTSIDE_RECORDS,
        },
        Source {
            name: "itdoginfo-youtube",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/youtube.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-meta",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/meta.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-twitter",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/twitter.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-telegram",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/telegram.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-discord",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/discord.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-tiktok",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/tiktok.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
        Source {
            name: "itdoginfo-google-ai",
            url: "https://raw.githubusercontent.com/itdoginfo/allow-domains/main/Services/google_ai.lst",
            target: SourceTarget::BlockedDomains,
            min_records: MIN_SERVICE_RECORDS,
        },
    ];
    &SOURCES
}

/// HTTP-загрузчик: url → байты. Абстракция нужна только ради мок-тестов.
pub trait Fetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, FetchError>;
}

/// Ошибка загрузки одного URL.
#[derive(Debug, Error)]
#[error("загрузка `{url}`: {message}")]
pub struct FetchError {
    pub url: String,
    pub message: String,
}

impl FetchError {
    /// Создаёт ошибку загрузки (используется мок-загрузчиком в тестах).
    pub fn new(url: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            message: message.into(),
        }
    }
}

/// Боевой загрузчик на ureq с rustls.
#[derive(Debug, Clone, Copy, Default)]
pub struct UreqFetcher;

impl Fetcher for UreqFetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        // Таймаут всего запроса: без него ureq может висеть на чтении вечно
        // (грабли заморозки TCP), а ручной update — блокироваться навсегда.
        let agent = ureq::builder()
            .timeout(std::time::Duration::from_secs(60))
            .build();
        let response = agent
            .get(url)
            .set("User-Agent", "vpn-chain/0.1")
            .call()
            .map_err(|error| FetchError::new(url, error.to_string()))?;
        let mut bytes = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut bytes)
            .map_err(|error| FetchError::new(url, format!("чтение ответа: {error}")))?;
        Ok(bytes)
    }
}

/// Счётчики списков в `meta.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCounts {
    pub blocked_domains: usize,
    pub blocked_subnets: usize,
    pub ru_domains: usize,
    pub ru_subnets: usize,
}

/// Сведения об одном источнике в `meta.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceRecord {
    pub name: String,
    pub url: String,
    pub records: usize,
}

/// Метаданные обновления: свежесть, счётчики, источники.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListsMeta {
    /// Время обновления в RFC3339 (UTC).
    pub updated_at: String,
    pub counts: ListCounts,
    pub sources: Vec<SourceRecord>,
}

/// Сведения о проверенном файле geodata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoAsset {
    pub name: String,
    pub bytes: usize,
}

/// Пути команды обновления.
#[derive(Debug, Clone, Copy)]
pub struct UpdatePaths<'a> {
    pub lists_path: &'a Path,
    pub assets_dir: &'a Path,
    pub config: &'a Path,
}

/// Результат команды обновления.
#[derive(Debug)]
pub struct UpdateReport {
    pub lists: Lists,
    pub meta: ListsMeta,
    pub geodata: Vec<GeoAsset>,
    pub outcome: ApplyOutcome,
}

/// Ошибки загрузки, валидации и сохранения списков.
#[derive(Debug, Error)]
pub enum ListsError {
    #[error(transparent)]
    Fetch(#[from] FetchError),
    #[error("источник `{name}`: {source}")]
    SourceFetch {
        name: String,
        #[source]
        source: FetchError,
    },
    #[error("источник `{name}`: строка {line}: {detail}")]
    InvalidEntry {
        name: String,
        line: usize,
        detail: String,
    },
    #[error("источник `{name}`: {records} записей ниже порога {minimum}")]
    BelowThreshold {
        name: String,
        records: usize,
        minimum: usize,
    },
    #[error("geodata `{file}`: некорректный .sha256sum: {detail}")]
    ChecksumFormat { file: String, detail: String },
    #[error("geodata `{file}`: sha256 не совпадает (ожидался {expected}, получен {actual})")]
    ChecksumMismatch {
        file: String,
        expected: String,
        actual: String,
    },
    #[error("файл `{path}`: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("сериализация списков: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("применение конфига: {0}")]
    Apply(#[from] ApplyError),
}

/// Разбирает CIDR-список: пустые строки и `#`-комментарии пропускаются,
/// одиночные IP превращаются в `/32` (IPv4) или `/128` (IPv6).
pub fn parse_cidr_list(source: &str, text: &str) -> Result<Vec<IpNet>, ListsError> {
    let mut parsed = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw);
        if line.is_empty() {
            continue;
        }
        let net = line
            .parse::<IpNet>()
            .ok()
            .or_else(|| line.parse::<IpAddr>().ok().map(ip_to_net))
            .ok_or_else(|| ListsError::InvalidEntry {
                name: source.to_string(),
                line: index + 1,
                detail: format!("некорректный CIDR `{line}`"),
            })?;
        parsed.push(net);
    }
    Ok(parsed)
}

/// Разбирает доменный список: пустые строки и `#`-комментарии пропускаются.
/// Проверяется базовая корректность домена (метки, длина, допустимые символы).
pub fn parse_domain_list(source: &str, text: &str) -> Result<Vec<String>, ListsError> {
    let mut parsed = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = strip_comment(raw);
        if line.is_empty() {
            continue;
        }
        if !is_valid_domain(line) {
            return Err(ListsError::InvalidEntry {
                name: source.to_string(),
                line: index + 1,
                detail: format!("некорректный домен `{line}`"),
            });
        }
        parsed.push(line.to_string());
    }
    Ok(parsed)
}

/// Скачивает все источники, валидирует их и собирает [`Lists`] + метаданные.
///
/// Любая ошибка (сеть, формат, порог) возвращается до записи файлов, поэтому
/// предыдущие `lists.json`/`meta.json` остаются нетронутыми.
pub fn download_lists(fetcher: &dyn Fetcher) -> Result<(Lists, ListsMeta), ListsError> {
    let mut blocked_domains = Vec::new();
    let mut blocked_subnets = Vec::new();
    let mut ru_domains = Vec::new();
    let ru_subnets = Vec::new();
    let mut sources = Vec::new();

    for source in default_sources() {
        let bytes = fetcher
            .fetch(source.url)
            .map_err(|source_error| ListsError::SourceFetch {
                name: source.name.to_string(),
                source: source_error,
            })?;
        let text = String::from_utf8_lossy(&bytes);
        let records = match source.target {
            SourceTarget::BlockedSubnets => {
                let parsed = parse_cidr_list(source.name, &text)?;
                check_threshold(source, parsed.len())?;
                blocked_subnets.extend(parsed);
                parsed_record_count(&text)
            }
            SourceTarget::BlockedDomains => {
                let parsed = parse_domain_list(source.name, &text)?;
                check_threshold(source, parsed.len())?;
                blocked_domains.extend(parsed);
                parsed_record_count(&text)
            }
            SourceTarget::RuDomains => {
                let parsed = parse_domain_list(source.name, &text)?;
                check_threshold(source, parsed.len())?;
                ru_domains.extend(parsed);
                parsed_record_count(&text)
            }
        };
        sources.push(SourceRecord {
            name: source.name.to_string(),
            url: source.url.to_string(),
            records,
        });
    }

    let lists = Lists {
        blocked_domains: sorted_strings(blocked_domains),
        blocked_subnets: sorted_subnets(blocked_subnets),
        ru_domains: sorted_strings(ru_domains),
        ru_subnets: sorted_subnets(ru_subnets),
    };
    let meta = ListsMeta {
        updated_at: now_rfc3339(),
        counts: ListCounts {
            blocked_domains: lists.blocked_domains.len(),
            blocked_subnets: lists.blocked_subnets.len(),
            ru_domains: lists.ru_domains.len(),
            ru_subnets: lists.ru_subnets.len(),
        },
        sources,
    };
    Ok((lists, meta))
}

/// Скачивает и сохраняет списки; используется командой `update`.
pub fn refresh_lists(fetcher: &dyn Fetcher, lists_path: &Path) -> Result<ListsMeta, ListsError> {
    let (lists, meta) = download_lists(fetcher)?;
    save_lists(lists_path, &lists, &meta)?;
    Ok(meta)
}

/// Атомарно пишет `lists.json` и соседний `meta.json`.
///
/// Оба временных файла создаются до замены: сбой записи не оставляет рабочие
/// файлы частично обновлёнными. Временные файлы не переживают сбой.
pub fn save_lists(lists_path: &Path, lists: &Lists, meta: &ListsMeta) -> Result<(), ListsError> {
    let meta_path = meta_path(lists_path);
    let lists_json = serde_json::to_string_pretty(lists)? + "\n";
    let meta_json = serde_json::to_string_pretty(meta)? + "\n";

    let lists_temp = write_temp(lists_path, lists_json.as_bytes())?;
    let meta_temp = match write_temp(&meta_path, meta_json.as_bytes()) {
        Ok(path) => path,
        Err(error) => {
            let _ = fs::remove_file(&lists_temp);
            return Err(error);
        }
    };
    if let Err(error) = replace(&lists_temp, lists_path) {
        let _ = fs::remove_file(&meta_temp);
        return Err(error);
    }
    replace(&meta_temp, &meta_path)
}

/// Путь `meta.json`: сосед `lists.json` в том же каталоге.
pub fn meta_path(lists_path: &Path) -> PathBuf {
    match lists_path.parent() {
        Some(dir) => dir.join("meta.json"),
        None => PathBuf::from("meta.json"),
    }
}

/// Скачивает geosite.dat/geoip.dat, сверяет sha256 и атомарно заменяет файлы
/// в каталоге ассетов. Файл с неверной суммой рабочий не подменяет.
pub fn update_geodata(
    fetcher: &dyn Fetcher,
    assets_dir: &Path,
) -> Result<Vec<GeoAsset>, ListsError> {
    let mut downloaded = Vec::new();
    for file in GEODATA_FILES {
        let data_url = format!("{GEODATA_BASE}/{file}");
        let sum_url = format!("{GEODATA_BASE}/{file}.sha256sum");
        let data = fetcher.fetch(&data_url)?;
        let checksum = fetcher.fetch(&sum_url)?;
        let expected = parse_sha256sum(&String::from_utf8_lossy(&checksum)).ok_or_else(|| {
            ListsError::ChecksumFormat {
                file: file.to_string(),
                detail: "нет 64-символьного hex-хеша".to_string(),
            }
        })?;
        let actual = sha256_hex(&data);
        if actual != expected {
            return Err(ListsError::ChecksumMismatch {
                file: file.to_string(),
                expected,
                actual,
            });
        }
        downloaded.push((file, data));
    }

    let mut assets = Vec::new();
    for (file, data) in downloaded {
        write_atomic(&assets_dir.join(file), &data)?;
        assets.push(GeoAsset {
            name: file.to_string(),
            bytes: data.len(),
        });
    }
    Ok(assets)
}

/// Полный цикл команды `update`: списки → geodata → рендер → применение.
///
/// Сбой загрузки/валидации происходит до записи и не меняет конфиг; сбой
/// geodata не подменяет рабочие ассеты и не применяет конфиг.
pub fn update(
    fetcher: &dyn Fetcher,
    state: &State,
    paths: &UpdatePaths<'_>,
    validator: &dyn ConfigValidator,
    restarter: &dyn ServiceRestarter,
) -> Result<UpdateReport, ListsError> {
    let (lists, meta) = download_lists(fetcher)?;
    let geodata = update_geodata(fetcher, paths.assets_dir)?;
    let outcome = apply(state, &lists, paths.config, validator, restarter)?;
    // Списки пишутся последними: любой сбой выше (загрузка, geodata, валидация
    // конфига) оставляет прежние lists.json/meta.json нетронутыми.
    save_lists(paths.lists_path, &lists, &meta)?;
    Ok(UpdateReport {
        lists,
        meta,
        geodata,
        outcome,
    })
}

/// SHA-256 в нижнем hex (для сверки geodata и тестов).
pub fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn check_threshold(source: &Source, records: usize) -> Result<(), ListsError> {
    if records < source.min_records {
        return Err(ListsError::BelowThreshold {
            name: source.name.to_string(),
            records,
            minimum: source.min_records,
        });
    }
    Ok(())
}

fn parsed_record_count(text: &str) -> usize {
    text.lines()
        .filter(|line| !strip_comment(line).is_empty())
        .count()
}

fn strip_comment(line: &str) -> &str {
    line.split('#').next().unwrap_or("").trim()
}

fn ip_to_net(ip: IpAddr) -> IpNet {
    let prefix = if ip.is_ipv4() { 32 } else { 128 };
    IpNet::new(ip, prefix).expect("длина префикса для IP всегда валидна")
}

fn is_valid_domain(domain: &str) -> bool {
    let domain = domain.strip_prefix('.').unwrap_or(domain);
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

fn sorted_strings(values: Vec<String>) -> Vec<String> {
    values
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn sorted_subnets(values: Vec<IpNet>) -> Vec<IpNet> {
    values
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn parse_sha256sum(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ListsError> {
    let temp = write_temp(path, bytes)?;
    replace(&temp, path)
}

/// Пишет временный файл рядом с целевым (та же ФС) и возвращает его путь.
fn write_temp(target: &Path, bytes: &[u8]) -> Result<PathBuf, ListsError> {
    ensure_parent(target)?;
    let temp = crate::apply::temp_path(target);
    if let Err(source) = fs::write(&temp, bytes) {
        let _ = fs::remove_file(&temp);
        return Err(ListsError::Io {
            path: temp.clone(),
            source,
        });
    }
    Ok(temp)
}

fn replace(temp: &Path, target: &Path) -> Result<(), ListsError> {
    if let Err(source) = fs::rename(temp, target) {
        let _ = fs::remove_file(temp);
        return Err(ListsError::Io {
            path: target.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn ensure_parent(path: &Path) -> Result<(), ListsError> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|source| ListsError::Io {
                path: dir.to_path_buf(),
                source,
            })?;
        }
    }
    Ok(())
}

/// Текущее время UTC в RFC3339 без внешних крейтов.
fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_rfc3339(secs)
}

/// Форматирует секунды Unix в RFC3339 (UTC).
fn format_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Дата из числа дней от 1970-01-01 (алгоритм Howard Hinnant).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::{format_rfc3339, parse_sha256sum, sha256_hex};

    #[test]
    fn rfc3339_epoch_and_known_timestamp() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
    }

    #[test]
    fn sha256sum_takes_first_hex_token() {
        let sum = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789  geosite.dat";
        assert_eq!(
            parse_sha256sum(sum).as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
        assert_eq!(parse_sha256sum("not-a-hash file"), None);
    }

    #[test]
    fn sha256_hex_matches_known_value() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
