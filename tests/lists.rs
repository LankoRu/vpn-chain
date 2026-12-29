//! Интеграционные тесты загрузчика списков (specs/list-updates): парсинг
//! фикстур, пороги, маппинг inside/outside, атомарность, meta, sha256 и
//! полный цикл `update`. Сеть замокана трейтом `Fetcher`; файловая система —
//! временные каталоги.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use clap::Parser;
use vpn_chain::apply::{ApplyOutcome, ConfigValidator, ServiceRestarter};
use vpn_chain::cli::{save_state, Cli, Command};
use vpn_chain::lists::{
    default_sources, download_lists, meta_path, parse_cidr_list, parse_domain_list, refresh_lists,
    save_lists, sha256_hex, update, update_geodata, FetchError, Fetcher, ListCounts, ListsMeta,
    SourceTarget, UpdatePaths,
};
use vpn_chain::render::Lists;
use vpn_chain::state::{AccessLog, DefaultRoute, Entrance, Panel, Probes, RealityInbound, State};

const CIDR_FIXTURE: &str = include_str!("fixtures/lists/cidr.lst");
const DOMAINS_FIXTURE: &str = include_str!("fixtures/lists/domains.lst");
const INSIDE_FIXTURE: &str = include_str!("fixtures/lists/inside-raw.lst");
const OUTSIDE_FIXTURE: &str = include_str!("fixtures/lists/outside-raw.lst");
const SERVICE_FIXTURE: &str = include_str!("fixtures/lists/service-youtube.lst");

const GEODATA_BASE: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "vpn-chain-lists-{name}-{}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("создание временной директории");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Мок-загрузчик: ответы по URL, отдельный набор сбоев, журнал вызовов.
struct MockFetcher {
    responses: HashMap<String, Vec<u8>>,
    failures: HashMap<String, String>,
}

impl MockFetcher {
    fn new(responses: HashMap<String, Vec<u8>>) -> Self {
        Self {
            responses,
            failures: HashMap::new(),
        }
    }

    fn failing(responses: HashMap<String, Vec<u8>>, url: &str) -> Self {
        let mut fetcher = Self::new(responses);
        fetcher
            .failures
            .insert(url.to_string(), "тест: сетевой сбой".to_string());
        fetcher
    }
}

impl Fetcher for MockFetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        if let Some(message) = self.failures.get(url) {
            return Err(FetchError::new(url, message.clone()));
        }
        self.responses
            .get(url)
            .cloned()
            .ok_or_else(|| FetchError::new(url, "нет мока для URL"))
    }
}

fn source_url(name: &str) -> String {
    default_sources()
        .iter()
        .find(|source| source.name == name)
        .unwrap_or_else(|| panic!("нет источника {name}"))
        .url
        .to_string()
}

/// Синтетические ответы ровно на пороге каждого источника.
fn valid_responses() -> HashMap<String, Vec<u8>> {
    let mut responses = HashMap::new();
    for source in default_sources() {
        let content = match source.target {
            SourceTarget::BlockedSubnets if source.name == "antifilter-ip" => (0..source
                .min_records)
                .map(|index| format!("10.0.{}.{}", index / 256, index % 256))
                .collect::<Vec<_>>()
                .join("\n"),
            SourceTarget::BlockedSubnets => (0..source.min_records)
                .map(|index| format!("10.{}.{}.0/24", index / 256, index % 256))
                .collect::<Vec<_>>()
                .join("\n"),
            SourceTarget::BlockedDomains => (0..source.min_records)
                .map(|index| format!("blocked-{}-{index}.example.org", source.name))
                .collect::<Vec<_>>()
                .join("\n"),
            SourceTarget::RuDomains => (0..source.min_records)
                .map(|index| format!("ru-{index}.example.org"))
                .collect::<Vec<_>>()
                .join("\n"),
        };
        responses.insert(source.url.to_string(), content.into_bytes());
    }
    responses
}

/// Добавляет фикстуры к сгенерированным ответам, не опускаясь ниже порогов.
fn with_fixtures(mut responses: HashMap<String, Vec<u8>>) -> HashMap<String, Vec<u8>> {
    for (name, fixture) in [
        ("domains", DOMAINS_FIXTURE),
        ("itdoginfo-inside", INSIDE_FIXTURE),
        ("itdoginfo-outside", OUTSIDE_FIXTURE),
        ("itdoginfo-youtube", SERVICE_FIXTURE),
    ] {
        let url = source_url(name);
        let existing = String::from_utf8(responses.remove(&url).unwrap()).unwrap();
        responses.insert(url, format!("{existing}\n{fixture}").into_bytes());
    }
    responses
}

fn with_geodata(responses: &mut HashMap<String, Vec<u8>>) {
    for file in ["geosite.dat", "geoip.dat"] {
        let data = format!("geodata:{file}").into_bytes();
        responses.insert(format!("{GEODATA_BASE}/{file}"), data.clone());
        responses.insert(
            format!("{GEODATA_BASE}/{file}.sha256sum"),
            format!("{}  {file}\n", sha256_hex(&data)).into_bytes(),
        );
    }
}

fn sample_state() -> State {
    State {
        entrance: Entrance {
            domain: "vpn.example.org".to_string(),
            reality: RealityInbound {
                private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                short_ids: vec![String::new()],
                dest: "127.0.0.1:8443".to_string(),
            },
            awg: None,
            ru_egress_ip: None,
        },
        users: Vec::new(),
        exits: Vec::new(),
        pins: Vec::new(),
        custom_direct: Vec::new(),
        custom_blocked: Vec::new(),
        probes: Probes {
            interval: "30s".to_string(),
            sampling: 3,
            timeout: "10s".to_string(),
        },
        default_route: DefaultRoute::Balancer,
        panel: Panel {
            // Тесты `update` не про access-лог: путь по умолчанию требует
            // привилегированного /var/log, а xray -test открывает файл лога.
            access_log: AccessLog {
                enabled: false,
                ..AccessLog::default()
            },
            ..Panel::default()
        },
    }
}

struct RecordingValidator {
    fail: bool,
    calls: RefCell<Vec<PathBuf>>,
}

impl RecordingValidator {
    fn new(fail: bool) -> Self {
        Self {
            fail,
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl ConfigValidator for RecordingValidator {
    fn validate(&self, config_path: &Path) -> Result<(), String> {
        self.calls.borrow_mut().push(config_path.to_path_buf());
        if self.fail {
            Err("тест: конфиг невалиден".to_string())
        } else {
            Ok(())
        }
    }
}

struct CountingRestarter {
    calls: Cell<u32>,
}

impl CountingRestarter {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }

    fn calls(&self) -> u32 {
        self.calls.get()
    }
}

impl ServiceRestarter for CountingRestarter {
    fn restart(&self) -> Result<(), String> {
        self.calls.set(self.calls.get() + 1);
        Ok(())
    }
}

#[test]
fn parse_cidr_skips_comments_blank_and_plain_ip() {
    let parsed = parse_cidr_list("test", CIDR_FIXTURE).expect("парсинг CIDR");
    assert_eq!(parsed.len(), 3);
    assert_eq!(parsed[0], "1.2.3.4/32".parse().unwrap());
    assert_eq!(parsed[1], "203.0.113.0/24".parse().unwrap());
    assert_eq!(parsed[2], "198.51.100.0/24".parse().unwrap());
}

#[test]
fn parse_domains_skips_comments_and_keeps_leading_dot() {
    let parsed = parse_domain_list("test", DOMAINS_FIXTURE).expect("парсинг доменов");
    assert_eq!(parsed, ["example.org", ".ua", "sub.example.net"]);
}

#[test]
fn invalid_cidr_is_rejected_with_line_number() {
    let error = parse_cidr_list("test", "203.0.113.0/24\nnot-a-cidr").unwrap_err();
    assert!(matches!(
        error,
        vpn_chain::lists::ListsError::InvalidEntry { line: 2, .. }
    ));
    assert!(error.to_string().contains("not-a-cidr"));
}

#[test]
fn invalid_domain_is_rejected() {
    let error = parse_domain_list("test", "ok.example.org\nbad domain").unwrap_err();
    assert!(error.to_string().contains("некорректный домен"));
}

#[test]
fn download_maps_inside_to_blocked_and_outside_to_ru() {
    let fetcher = MockFetcher::new(with_fixtures(valid_responses()));
    let (lists, meta) = download_lists(&fetcher).expect("загрузка списков");

    assert!(lists
        .blocked_domains
        .contains(&"inside.example.org".to_string()));
    assert!(lists.blocked_domains.contains(&"youtube.com".to_string()));
    assert!(lists
        .ru_domains
        .contains(&"outside.example.org".to_string()));
    assert!(!lists
        .blocked_domains
        .contains(&"outside.example.org".to_string()));
    assert!(!lists.ru_domains.contains(&"inside.example.org".to_string()));

    assert_eq!(meta.sources.len(), default_sources().len());
    assert_eq!(meta.counts.blocked_domains, lists.blocked_domains.len());
    assert_eq!(meta.counts.blocked_subnets, lists.blocked_subnets.len());
    assert_eq!(meta.counts.ru_domains, lists.ru_domains.len());
    assert_eq!(meta.counts.ru_subnets, lists.ru_subnets.len());
}

#[test]
fn source_below_threshold_fails() {
    let mut responses = valid_responses();
    responses.insert(source_url("antifilter-ip"), b"1.2.3.4\n".to_vec());
    let fetcher = MockFetcher::new(responses);
    let error = download_lists(&fetcher).unwrap_err();
    assert!(matches!(
        error,
        vpn_chain::lists::ListsError::BelowThreshold {
            ref name,
            records: 1,
            minimum: 10_000,
        } if name == "antifilter-ip"
    ));
}

#[test]
fn refresh_failure_keeps_old_lists_and_meta() {
    let dir = TempDir::new("keep-old");
    let lists_path = dir.join("lists.json");
    let old_lists = Lists {
        blocked_domains: vec!["old.example.org".to_string()],
        ..Lists::default()
    };
    let old_meta = ListsMeta {
        updated_at: "2020-01-01T00:00:00Z".to_string(),
        counts: ListCounts {
            blocked_domains: 1,
            blocked_subnets: 0,
            ru_domains: 0,
            ru_subnets: 0,
        },
        sources: Vec::new(),
    };
    save_lists(&lists_path, &old_lists, &old_meta).expect("запись старых списков");
    let old_lists_bytes = fs::read(&lists_path).unwrap();
    let old_meta_bytes = fs::read(meta_path(&lists_path)).unwrap();

    let failing = source_url("community");
    let fetcher = MockFetcher::failing(valid_responses(), &failing);
    let error = refresh_lists(&fetcher, &lists_path).unwrap_err();
    assert!(error.to_string().contains("сетевой сбой"));
    assert_eq!(fs::read(&lists_path).unwrap(), old_lists_bytes);
    assert_eq!(fs::read(meta_path(&lists_path)).unwrap(), old_meta_bytes);
}

#[test]
fn save_lists_is_atomic_and_meta_counts_match() {
    let dir = TempDir::new("atomic");
    let lists_path = dir.join("lists.json");
    let (lists, meta) = download_lists(&MockFetcher::new(valid_responses())).unwrap();

    save_lists(&lists_path, &lists, &meta).expect("сохранение");

    let mut names: Vec<String> = fs::read_dir(&dir.path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["lists.json", "meta.json"]);

    let written: Lists = serde_json::from_str(&fs::read_to_string(&lists_path).unwrap()).unwrap();
    assert_eq!(written, lists);

    let written_meta: ListsMeta =
        serde_json::from_str(&fs::read_to_string(meta_path(&lists_path)).unwrap()).unwrap();
    assert_eq!(
        written_meta.counts.blocked_domains,
        lists.blocked_domains.len()
    );
    assert_eq!(written_meta.updated_at.len(), 20);
    assert!(written_meta.updated_at.ends_with('Z'));
}

#[test]
fn geodata_verified_and_replaced() {
    let dir = TempDir::new("geo-ok");
    let mut responses = HashMap::new();
    with_geodata(&mut responses);
    let fetcher = MockFetcher::new(responses);

    let assets = update_geodata(&fetcher, &dir.path).expect("geodata");
    assert_eq!(assets.len(), 2);
    assert_eq!(
        fs::read(dir.join("geosite.dat")).unwrap(),
        b"geodata:geosite.dat"
    );
    assert_eq!(
        fs::read(dir.join("geoip.dat")).unwrap(),
        b"geodata:geoip.dat"
    );
}

#[test]
fn geodata_bad_checksum_keeps_old_asset() {
    let dir = TempDir::new("geo-bad");
    fs::write(dir.join("geosite.dat"), b"old-geosite").unwrap();
    let mut responses = HashMap::new();
    with_geodata(&mut responses);
    responses.insert(
        format!("{GEODATA_BASE}/geosite.dat.sha256sum"),
        b"0000000000000000000000000000000000000000000000000000000000000000  geosite.dat\n".to_vec(),
    );
    let fetcher = MockFetcher::new(responses);

    let error = update_geodata(&fetcher, &dir.path).unwrap_err();
    assert!(matches!(
        error,
        vpn_chain::lists::ListsError::ChecksumMismatch { ref file, .. } if file == "geosite.dat"
    ));
    assert_eq!(fs::read(dir.join("geosite.dat")).unwrap(), b"old-geosite");
}

#[test]
fn update_writes_lists_and_applies_config() {
    let dir = TempDir::new("update-ok");
    let state_path = dir.join("state.json");
    let lists_path = dir.join("lists.json");
    let config = dir.join("xray.json");
    let assets = dir.join("assets");
    let state = sample_state();
    save_state(&state_path, &state).expect("state");

    let mut responses = with_fixtures(valid_responses());
    with_geodata(&mut responses);
    let fetcher = MockFetcher::new(responses);
    let validator = RecordingValidator::new(false);
    let restarter = CountingRestarter::new();

    let report = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &lists_path,
            assets_dir: &assets,
            config: &config,
        },
        &validator,
        &restarter,
    )
    .expect("update");

    assert_eq!(report.outcome, ApplyOutcome::Applied);
    assert_eq!(restarter.calls(), 1);
    assert_eq!(validator.calls.borrow().len(), 1);
    assert!(lists_path.exists());
    assert!(meta_path(&lists_path).exists());
    assert!(assets.join("geosite.dat").exists());
    assert!(assets.join("geoip.dat").exists());
    let rendered = fs::read_to_string(&config).unwrap();
    assert!(rendered.contains("inside.example.org"));
    assert!(rendered.contains("outside.example.org"));
}

#[test]
fn update_failure_does_not_apply_or_touch_old_lists() {
    let dir = TempDir::new("update-fail");
    let state_path = dir.join("state.json");
    let lists_path = dir.join("lists.json");
    let config = dir.join("xray.json");
    let assets = dir.join("assets");
    let state = sample_state();
    save_state(&state_path, &state).expect("state");

    let old_lists = Lists::default();
    let old_meta = ListsMeta {
        updated_at: "2020-01-01T00:00:00Z".to_string(),
        counts: ListCounts {
            blocked_domains: 0,
            blocked_subnets: 0,
            ru_domains: 0,
            ru_subnets: 0,
        },
        sources: Vec::new(),
    };
    save_lists(&lists_path, &old_lists, &old_meta).unwrap();
    let old_bytes = fs::read(&lists_path).unwrap();

    let fetcher = MockFetcher::failing(valid_responses(), &source_url("antifilter-ip"));
    let validator = RecordingValidator::new(false);
    let restarter = CountingRestarter::new();

    let error = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &lists_path,
            assets_dir: &assets,
            config: &config,
        },
        &validator,
        &restarter,
    )
    .unwrap_err();

    assert!(error.to_string().contains("antifilter-ip"));
    assert_eq!(restarter.calls(), 0);
    assert!(validator.calls.borrow().is_empty());
    assert!(!config.exists());
    assert_eq!(fs::read(&lists_path).unwrap(), old_bytes);
}

#[test]
fn update_geodata_failure_keeps_old_lists_and_meta() {
    let dir = TempDir::new("update-geo-fail");
    let lists_path = dir.join("lists.json");
    let config = dir.join("xray.json");
    let assets = dir.join("assets");
    let state = sample_state();

    let old_lists = Lists::default();
    let old_meta = ListsMeta {
        updated_at: "2020-01-01T00:00:00Z".to_string(),
        counts: ListCounts {
            blocked_domains: 0,
            blocked_subnets: 0,
            ru_domains: 0,
            ru_subnets: 0,
        },
        sources: Vec::new(),
    };
    save_lists(&lists_path, &old_lists, &old_meta).unwrap();
    let old_lists_bytes = fs::read(&lists_path).unwrap();
    let old_meta_bytes = fs::read(vpn_chain::lists::meta_path(&lists_path)).unwrap();

    // Списки валидны, но sha256 geosite.dat неверна -> сбой geodata.
    let mut responses = with_fixtures(valid_responses());
    with_geodata(&mut responses);
    responses.insert(
        format!("{GEODATA_BASE}/geosite.dat.sha256sum"),
        b"0000000000000000000000000000000000000000000000000000000000000000  geosite.dat\n".to_vec(),
    );
    let fetcher = MockFetcher::new(responses);
    let validator = RecordingValidator::new(false);
    let restarter = CountingRestarter::new();

    let error = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &lists_path,
            assets_dir: &assets,
            config: &config,
        },
        &validator,
        &restarter,
    )
    .unwrap_err();

    assert!(matches!(
        error,
        vpn_chain::lists::ListsError::ChecksumMismatch { .. }
    ));
    assert_eq!(restarter.calls(), 0);
    assert!(validator.calls.borrow().is_empty());
    assert!(!config.exists());
    assert_eq!(fs::read(&lists_path).unwrap(), old_lists_bytes);
    assert_eq!(
        fs::read(vpn_chain::lists::meta_path(&lists_path)).unwrap(),
        old_meta_bytes
    );
}

#[test]
fn update_parse_failure_does_not_apply() {
    let dir = TempDir::new("update-parse-fail");
    let state = sample_state();
    let config = dir.join("xray.json");
    let mut responses = valid_responses();
    responses.insert(
        source_url("domains"),
        "bad domain with spaces\n".as_bytes().to_vec(),
    );
    let fetcher = MockFetcher::new(responses);
    let validator = RecordingValidator::new(false);
    let restarter = CountingRestarter::new();

    let error = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &dir.join("lists.json"),
            assets_dir: &dir.join("assets"),
            config: &config,
        },
        &validator,
        &restarter,
    )
    .unwrap_err();

    assert!(error.to_string().contains("некорректный домен"));
    assert_eq!(restarter.calls(), 0);
    assert!(!config.exists());
}

#[test]
fn update_validator_failure_keeps_config_and_does_not_restart() {
    let dir = TempDir::new("update-validator-fail");
    let state = sample_state();
    let config = dir.join("xray.json");
    fs::write(&config, b"old-config").unwrap();
    let mut responses = valid_responses();
    with_geodata(&mut responses);
    let fetcher = MockFetcher::new(responses);
    let validator = RecordingValidator::new(true);
    let restarter = CountingRestarter::new();

    let error = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &dir.join("lists.json"),
            assets_dir: &dir.join("assets"),
            config: &config,
        },
        &validator,
        &restarter,
    )
    .unwrap_err();

    assert!(error.to_string().contains("валидац"));
    assert_eq!(restarter.calls(), 0);
    assert_eq!(fs::read(&config).unwrap(), b"old-config");
}

#[test]
fn cli_parses_update_with_paths() {
    let cli = Cli::try_parse_from([
        "vpn-chain",
        "update",
        "--lists-path",
        "/tmp/lists.json",
        "--assets-dir",
        "/tmp/assets",
        "--config",
        "/tmp/xray.json",
        "--unit",
        "xray",
    ])
    .expect("разбор update");
    assert!(matches!(
        cli.command,
        Command::Update {
            ref lists_path,
            ref assets_dir,
            ref config,
            ref unit,
            ..
        } if lists_path == Path::new("/tmp/lists.json")
            && assets_dir == Path::new("/tmp/assets")
            && config == Path::new("/tmp/xray.json")
            && unit == "xray"
    ));
}

/// Реальная загрузка источников и geodata + `xray run -test` с фактическими
/// объёмами (вне обычного прогона: сеть и ~10 МБ geodata). Запуск:
/// `VPN_CHAIN_XRAY_BIN=$PWD/.tmp/xray/xray cargo test --test lists real_smoke -- --ignored`.
#[test]
#[ignore = "реальная сеть и xray; запускается вручную"]
fn real_smoke_download_and_xray() {
    let Ok(xray) = std::env::var("VPN_CHAIN_XRAY_BIN") else {
        eprintln!("VPN_CHAIN_XRAY_BIN не задан: smoke пропущен");
        return;
    };
    let dir = TempDir::new("real-smoke");
    let state_path = dir.join("state.json");
    let lists_path = dir.join("lists.json");
    let config = dir.join("xray.json");
    let assets = dir.join("assets");
    let state = sample_state();
    save_state(&state_path, &state).expect("state");

    let fetcher = vpn_chain::lists::UreqFetcher;
    let validator = vpn_chain::apply::XrayTestValidator {
        binary: PathBuf::from(xray),
    };
    let restarter = CountingRestarter::new();
    let report = update(
        &fetcher,
        &state,
        &UpdatePaths {
            lists_path: &lists_path,
            assets_dir: &assets,
            config: &config,
        },
        &validator,
        &restarter,
    )
    .expect("реальное обновление списков");

    eprintln!(
        "реальные списки: blocked {}/{}, ru {}/{}, источников {}",
        report.lists.blocked_domains.len(),
        report.lists.blocked_subnets.len(),
        report.lists.ru_domains.len(),
        report.lists.ru_subnets.len(),
        report.meta.sources.len()
    );
    for asset in &report.geodata {
        eprintln!("geodata {}: {} Б", asset.name, asset.bytes);
    }
    assert!(!report.lists.blocked_subnets.is_empty());
    assert!(!report.lists.blocked_domains.is_empty());
    assert_eq!(report.outcome, ApplyOutcome::Applied);
    assert_eq!(restarter.calls(), 1);
    assert!(lists_path.exists());
    assert!(meta_path(&lists_path).exists());
}
