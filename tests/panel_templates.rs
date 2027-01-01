//! Проверка шаблонов развёртывания панели (M9): systemd-юнит и nginx-фрагмент.
//! Тесты декоративные по смыслу (файлы читают люди), но ловят две реальные
//! ошибки: директивы, ломающие запись состояния, и утечку адресов в репозиторий.

use std::fs;
use std::path::{Path, PathBuf};

/// Подстроки реальной инфраструктуры из gitignored файла (без него — пусто).
fn infra_markers() -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("servers/infra-markers.txt");
    match fs::read_to_string(&path) {
        Ok(text) => text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.to_ascii_lowercase())
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn repo_file(rel: &str) -> String {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn panel_unit_runs_serve_and_keeps_state_writable() {
    let unit = repo_file("config/vpn-chain-panel.service.tpl");
    assert!(unit.contains(
        "ExecStart=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json panel serve"
    ));
    // каталоги создаются юнитом: xray падает без каталога access-лога
    assert!(unit.contains("RuntimeDirectory=vpn-chain"));
    assert!(unit.contains("LogsDirectory=vpn-chain"));
    assert!(unit.contains("Restart=always"));
    assert!(unit.contains("CPUQuota="));
    assert!(unit.contains("MemoryMax="));
    // ProtectSystem=full перевёл бы /etc в read-only и сломал смену force
    let active = unit
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect::<Vec<_>>();
    assert!(
        !active.iter().any(|l| l.starts_with("ProtectSystem=full")),
        "юнит блокирует запись состояния: {active:?}"
    );
    assert!(unit.contains("ReadWritePaths=/run/vpn-chain /var/log/vpn-chain /etc/vpn-chain"));
    // M5: применение конфига из вкладки «Пользователи» требует цели и юнита
    assert!(unit.contains("--config /etc/vpn-chain/xray.json"));
    assert!(unit.contains("--unit vpn-chain-xray"));
    assert!(unit.contains("--lists /etc/vpn-chain/lists.json"));
    // юнит не слушает наружу: адрес только в комментарии/по умолчанию
    assert!(!unit.contains("--bind 0.0.0.0"));
}

#[test]
fn nginx_fragment_protects_and_proxies_to_loopback() {
    let conf = repo_file("config/nginx-panel-location.conf.tpl");
    assert!(conf.contains("auth_basic_user_file /etc/vpn-chain/panel.htpasswd"));
    assert!(conf.contains("limit_req zone=vpn_chain_panel"));
    assert!(conf.contains("proxy_pass http://127.0.0.1:8787/"));
    // секреты не уходят дальше nginx
    assert!(conf.contains("proxy_set_header Authorization     \"\""));
    // заполнители вместо реальных значений
    assert!(conf.contains("PANEL_PREFIX"));
    assert!(conf.contains("RU_DOMAIN"));
}

#[test]
fn subscription_fragment_proxies_only_tokens_to_loopback() {
    let conf = repo_file("config/nginx-sub-location.conf.tpl");
    // наружу проксируется ровно токен из 32 hex, и только на loopback панели
    assert!(conf.contains("[0-9a-f]{32})"));
    assert!(conf.contains("proxy_pass http://127.0.0.1:8787/sub/$sub_token"));
    // секрет — сам токен: базовой аутентификации нет, зато есть лимит и отключение лога
    assert!(!conf.contains("auth_basic_user_file"));
    assert!(conf.contains("limit_req zone=vpn_chain_sub"));
    assert!(conf.contains("access_log off"));
    // прочие пути префикса закрыты, заполнители вместо реальных значений
    assert!(conf.contains("return 404"));
    assert!(conf.contains("SUB_PREFIX"));
    assert!(conf.contains("RU_DOMAIN"));
}

#[test]
fn deploy_templates_do_not_leak_addresses_or_secrets() {
    let infra_markers = infra_markers();
    for rel in [
        "config/vpn-chain-panel.service.tpl",
        "config/nginx-panel-location.conf.tpl",
        "config/nginx-sub-location.conf.tpl",
        "docs/users.md",
        "docs/panel.md",
        "src/users.rs",
        "tests/users.rs",
        "openspec/changes/archive/2027-01-01-m9-panel-users/proposal.md",
        "openspec/changes/archive/2027-01-01-m9-panel-users/design.md",
        "openspec/changes/archive/2027-01-01-m9-panel-users/specs/control-panel/spec.md",
        "openspec/changes/archive/2027-01-01-m9-panel-users/tasks.md",
        "openspec/changes/archive/2027-01-01-m10-panel-ui/proposal.md",
        "openspec/changes/archive/2027-01-01-m10-panel-ui/design.md",
        "openspec/changes/archive/2027-01-01-m10-panel-ui/specs/control-panel/spec.md",
        "openspec/changes/archive/2027-01-01-m10-panel-ui/tasks.md",
        "openspec/changes/archive/2027-01-01-m5-users-stats/proposal.md",
        "openspec/changes/archive/2027-01-01-m5-users-stats/design.md",
        "openspec/specs/users-traffic/spec.md",
        "assets/panel.css",
        "src/panel/mod.rs",
        "src/panel/status.rs",
        "src/panel/server.rs",
        "src/panel/html.rs",
        "src/panel/accesslog.rs",
        "openspec/specs/control-panel/spec.md",
        "openspec/specs/exit-path-fallback/spec.md",
        "openspec/specs/xray-rendering/spec.md",
        // архив change: если каталог переименуют/удалят — этот пункт просто
        // пропускается, проверка остальных файлов не страдает
        "openspec/changes/archive/2026-12-29-m9-panel-ui/proposal.md",
        "openspec/changes/archive/2026-12-29-m9-panel-ui/design.md",
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        // Маркеры реальной инфраструктуры (хостнеймы/домены/ключи) перечислены
        // в gitignored servers/infra-markers.txt — в репозитории их нет
        // намеренно, поэтому и здесь они не упоминаются. Нет файла — нет
        // проверки (CI на чистом клоне), IP-правило ниже работает всегда.
        for needle in &infra_markers {
            assert!(
                !text.to_ascii_lowercase().contains(needle.as_str()),
                "{rel}: найден маркер инфраструктуры ({needle})",
            );
        }
        // IPv4-адреса: разрешены только loopback и документальные (RFC 5737)
        for cap in ip_candidates(&text) {
            assert!(
                cap == "127.0.0.1"
                    || cap == "0.0.0.0"
                    || cap == "1.2.3.4"
                    || cap.starts_with("192.0.2.")
                    || cap.starts_with("198.51.100.")
                    || cap.starts_with("203.0.113.")
                    || cap.starts_with("10.")
                    || cap.starts_with("192.168.")
                    || cap.starts_with("172.16."),
                "{rel}: подозрительный адрес {cap}"
            );
        }
    }
}

/// Вытаскивает из текста все последовательности вида a.b.c.d.
fn ip_candidates(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut dots = 0;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            if bytes[i] == b'.' {
                dots += 1;
            }
            i += 1;
        }
        let token = &text[start..i];
        if dots == 3
            && token
                .split('.')
                .all(|part| !part.is_empty() && part.len() <= 3)
        {
            if let Some(last) = text.as_bytes().get(i) {
                if last.is_ascii_digit() || *last == b'.' {
                    continue;
                }
            }
            out.push(token.to_string());
        }
    }
    out
}
