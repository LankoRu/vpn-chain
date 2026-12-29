//! HTML-слой панели: страница и фрагменты для htmx (серверный рендер).
//!
//! Все внешние строки (назначения из лога, теги, ошибки xray) экранируются —
//! в access-логе может оказаться что угодно, вплоть до `<script>`.

use crate::panel::accesslog::{
    format_clock, format_hms, human_age, human_bytes, human_duration, ConnRow,
};
use crate::panel::status::{ChannelRow, ExitRow, PanelStatus};
use crate::state::ForceMode;

/// htmx впечатан в бинарь: странице не нужен CDN (design D5).
pub const HTMX_JS: &str = include_str!("../../assets/htmx.min.js");

/// Стили панели (минимальные, без внешних шрифтов).
pub const PANEL_CSS: &str = include_str!("../../assets/panel.css");

/// Экранировать значение для HTML.
pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Каркас страницы: два самообновляющихся блока + подпись источника.
pub fn page(nonce: &str, ttl_secs: u64) -> String {
    // Каналы и онлайн — раз в ttl; список подключений — вдвое чаще: он обязан
    // обновляться «на лету», а его дешёвый путь не трогает xray api.
    let interval = (ttl_secs.max(1) * 1000).to_string();
    let fast = ((ttl_secs.max(1) * 1000) / 2).max(500).to_string();
    format!(
        r#"<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="panel-nonce" content="{nonce}">
<title>vpn-chain — каналы и подключения</title>
<link rel="stylesheet" href="assets/panel.css">
<script src="assets/htmx.min.js"></script>
</head><body>
<header><h1>vpn-chain</h1><span class="muted">русский вход · панель наблюдения</span></header>
<section id="channels" hx-get="frag/channels" hx-trigger="every {interval}ms" hx-swap="innerHTML"></section>
<section id="conns" hx-get="frag/conns" hx-trigger="every {fast}ms" hx-swap="innerHTML"></section>
<section id="online" hx-get="frag/online" hx-trigger="every {interval}ms" hx-swap="innerHTML"></section>
<noscript><p>Для автообновления нужен JS (htmx). Обновляйте страницу вручную.</p></noscript>
</body></html>"#
    )
}

/// Фрагмент «Каналы»: по выходу — очередь путей, статусы, force, счётчики.
pub fn channels(snapshot: &PanelStatus, rows: Option<&ExitRow>) -> String {
    let mut out = String::new();
    out.push_str("<h2>Каналы выхода</h2>");
    out.push_str(&status_line(snapshot));
    let exits: Vec<&ExitRow> = match rows {
        Some(one) => vec![one],
        None => snapshot.exits.iter().collect(),
    };
    for exit in exits {
        out.push_str(&exit_block(snapshot, exit));
    }
    if rows.is_none() {
        if let Some(global) = &snapshot.global {
            out.push_str(&exit_block(snapshot, global));
        }
    }
    if snapshot.exits.is_empty() && rows.is_none() {
        out.push_str("<p class=\"warn\">Выходы не заведены: добавьте выход через CLI.</p>");
    }
    out
}

fn status_line(snapshot: &PanelStatus) -> String {
    let xray = if snapshot.xray_reachable {
        match snapshot.xray_uptime_secs {
            Some(secs) => format!("xray активен, аптайм {}", human_duration(secs)),
            None => "xray активен".to_string(),
        }
    } else {
        "<span class=\"warn\">xray недоступен</span>".to_string()
    };
    let stale = snapshot.panel.stale_after_secs;
    let controller = match snapshot.snapshot_age_secs {
        Some(age) if age > stale => {
            format!("<span class=\"warn\">снимок перебора устарел: {age} с назад</span>")
        }
        Some(age) => format!("снимок перебора: {age} с назад"),
        None => "<span class=\"warn\">снимка перебора нет (служба fallback?)</span>".to_string(),
    };
    format!("<p class=\"muted\">{xray} · {controller}</p>")
}

fn exit_block(snapshot: &PanelStatus, exit: &ExitRow) -> String {
    let title = match &exit.exit {
        Some(name) => format!("Выход {name}"),
        None => "Перебор по умолчанию (bal-auto)".to_string(),
    };
    let mut out = String::new();
    out.push_str(&format!(
        "<h3>{} {}</h3>",
        escape(&title),
        auto_button(
            exit.exit.as_deref().unwrap_or(""),
            exit.force == ForceMode::Auto
        )
    ));
    out.push_str(&format!(
        "<p>балансировщик <code>{}</code> · force <b>{}</b> · намерение <b>{}</b> · override xray <b>{}</b>{}",
        escape(&exit.balancer),
        force_label(exit.force),
        tag_label(snapshot, exit.selection.as_deref()),
        tag_label(snapshot, exit.xray_override.as_deref()),
        if exit.exit.is_some() {
            format!(" · пинов {}", exit.pins)
        } else {
            String::new()
        }
    ));
    out.push_str("</p>");
    for warning in &exit.warnings {
        out.push_str(&format!("<p class=\"warn\">⚠ {}</p>", escape(warning)));
    }
    if exit.diverged() {
        out.push_str("<p class=\"warn\">⚠ намерение и фактический override различаются</p>");
    }
    if exit.channels.is_empty() {
        out.push_str("<p class=\"muted\">путей нет</p>");
        return out;
    }
    out.push_str("<table><thead><tr><th>путь</th><th>статус</th><th>пробы</th><th>отклик</th><th>трафик ↑/↓</th><th>force</th></tr></thead><tbody>");
    for channel in &exit.channels {
        out.push_str(&channel_row_html(snapshot, channel));
    }
    out.push_str("</tbody></table>");
    out
}

fn channel_row_html(snapshot: &PanelStatus, channel: &ChannelRow) -> String {
    let status = if !channel.probed {
        "<span class=\"unknown\">нет данных проб</span>".to_string()
    } else if channel.alive {
        "<span class=\"ok\">жив</span>".to_string()
    } else {
        "<span class=\"dead\">мёртв</span>".to_string()
    };
    let marks = {
        let mut marks = Vec::new();
        if channel.selected {
            marks.push("выбран");
        }
        if channel.active_in_xray {
            marks.push("в xray");
        }
        if !channel.candidate {
            marks.push("вне force");
        }
        if channel.forced {
            marks.push("force");
        }
        marks.join(", ")
    };
    let probes = format!("↑{} ↓{}", channel.ok_streak, channel.fail_streak);
    let latency = match (channel.last_probe_ms, channel.last_probe_at_ms) {
        (Some(ms), Some(at)) => format!(
            "{ms} мс · {} назад",
            human_age(snapshot.generated_at_ms, at)
        ),
        (Some(ms), None) => format!("{ms} мс"),
        _ => "—".to_string(),
    };
    let error = channel
        .last_error
        .as_deref()
        .map(|e| {
            format!(
                "<div class=\"muted small\">{}</div>",
                escape(&truncate(e, 120))
            )
        })
        .unwrap_or_default();
    format!(
        "<tr><td><code>{}</code><div class=\"muted small\">{}</div></td><td>{}<div class=\"muted small\">{}</div></td><td>{}</td><td>{}{}</td><td>{}</td><td>{}</td></tr>",
        channel.kind.suffix(),
        escape(&channel.tag),
        status,
        escape(&marks),
        probes,
        latency,
        error,
        human_bytes(channel.up) + " / " + &human_bytes(channel.down),
        force_buttons(&channel.exit, channel.kind, channel.forced),
    )
}

/// Кнопки force: форма на путь (auto рядом). Носитель подставляется при
/// отдаче фрагмента (`inject_nonce`).
fn force_buttons(exit: &str, kind: crate::state::PathKind, is_current: bool) -> String {
    let kind_name = kind.suffix();
    let disabled = if is_current { " disabled" } else { "" };
    format!(
        "<form method=\"post\" action=\"action/force\" hx-post=\"action/force\" hx-swap=\"none\">         <input type=\"hidden\" name=\"exit\" value=\"{exit}\">         <input type=\"hidden\" name=\"force\" value=\"{kind}\">         <input type=\"hidden\" name=\"nonce\" value=\"{{nonce}}\">         <button type=\"submit\"{disabled}>{label}</button></form>",
        exit = escape(exit),
        kind = kind_name,
        disabled = disabled,
        label = kind_name,
    )
}

/// Форма снятия force.
fn auto_button(exit: &str, is_auto: bool) -> String {
    let disabled = if is_auto { " disabled" } else { "" };
    format!(
        "<form method=\"post\" action=\"action/force\" hx-post=\"action/force\" hx-swap=\"none\">         <input type=\"hidden\" name=\"exit\" value=\"{exit}\">         <input type=\"hidden\" name=\"force\" value=\"auto\">         <input type=\"hidden\" name=\"nonce\" value=\"{{nonce}}\">         <button type=\"submit\"{disabled}>auto</button></form>",
        exit = escape(exit),
        disabled = disabled,
    )
}

/// Фрагмент «Подключения»: бегущий список из access-лога.
pub fn conns(snapshot: &PanelStatus, rows: &[ConnRow], skipped: u64) -> String {
    let mut out = String::new();
    out.push_str("<h2>Подключения (последние)</h2>");
    out.push_str(&format!(
        "<p class=\"muted\">источник: {} · {} · буфер {} записей · без истории</p>",
        escape(&snapshot.access.path.display().to_string()),
        if snapshot.access.exists {
            format!("размер {}", human_bytes(snapshot.access.size_bytes))
        } else {
            "файла лога ещё нет".to_string()
        },
        snapshot.panel.ring_size,
    ));
    if !snapshot.access.enabled {
        out.push_str("<p class=\"warn\">⚠ access-лог выключен в состоянии — список пуст.</p>");
    }
    if skipped > 0 {
        out.push_str(&format!(
            "<p class=\"muted small\">нераспознанных строк лога: {skipped}</p>"
        ));
    }
    if rows.is_empty() {
        out.push_str(
            "<p class=\"muted\">Записей нет: соединений не было или лог только что ротирован.</p>",
        );
        return out;
    }
    out.push_str("<table><thead><tr><th>обновлено</th><th>источник</th><th>прото</th><th>назначение</th><th>куда</th><th>пользователь</th><th>×</th></tr></thead><tbody>");
    for row in rows {
        let age = human_age(snapshot.generated_at_ms, row.last_seen_ms);
        // подсветка: строка жила меньше 10 с — видно, что список живой
        let fresh = if snapshot.generated_at_ms.saturating_sub(row.last_seen_ms) < 10_000 {
            " fresh"
        } else {
            ""
        };
        out.push_str(&format!(
            "<tr class=\"{}{}\"><td title=\"первое соединение: {}\"><b>{}</b><span class=\"muted small\"> {}</span></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
            if row.accepted { "ok-row" } else { "dead-row" },
            fresh,
            format_hms(row.first_seen_ms, snapshot.local_offset_secs),
            format_clock(row.last_seen_ms, snapshot.local_offset_secs),
            age,
            escape(&row.from),
            row.proto(),
            escape(&row.target_display()),
            direction_label(snapshot, row),
            short_identity(row.email.as_deref()),
            row.count,
        ));
    }
    out.push_str("</tbody></table>");
    out
}

/// Куда ушёл запрос: выход+путь / напрямую / заблокирован / неизвестный тег.
pub fn direction_label(snapshot: &PanelStatus, row: &ConnRow) -> String {
    let Some(outbound) = row.outbound.as_deref() else {
        return if row.accepted {
            "<span class=\"unknown\">не указан</span>".to_string()
        } else {
            "<span class=\"dead\">отказ</span>".to_string()
        };
    };
    match outbound {
        "direct" => "напрямую (RU)".to_string(),
        "block" => "заблокирован".to_string(),
        "dns" => "DNS входа".to_string(),
        "api" => "служебный API".to_string(),
        other => {
            for exit in &snapshot.exits {
                if let Some(channel) = exit.channels.iter().find(|c| c.tag == other) {
                    let mark = if channel.probed && !channel.alive {
                        " <span class=\"dead\">(мёртв)</span>"
                    } else {
                        ""
                    };
                    return format!(
                        "выход <b>{}</b> · {}{mark}",
                        escape(&channel.exit),
                        channel.kind.suffix(),
                    );
                }
            }
            format!("<span class=\"unknown\">{}</span>", escape(other))
        }
    }
}

/// Фрагмент «Онлайн»: пользователи и их адреса.
pub fn online(snapshot: &PanelStatus, rows: &[ConnRow]) -> String {
    let mut out = String::new();
    out.push_str("<h2>Онлайн</h2>");
    if !snapshot.online.is_empty() {
        out.push_str("<table><thead><tr><th>пользователь</th><th>адреса источника</th><th>трафик ↑/↓</th></tr></thead><tbody>");
        for user in &snapshot.online {
            out.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td>{} / {}</td></tr>",
                short_identity(Some(&user.label)),
                escape(
                    &user
                        .ips
                        .iter()
                        .map(|(ip, seen)| format!(
                            "{ip} ({} назад)",
                            human_age(snapshot.generated_at_ms, *seen)
                        ))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                human_bytes(user.uplink),
                human_bytes(user.downlink),
            ));
        }
        out.push_str("</tbody></table>");
    } else if !rows.is_empty() {
        // Fallback: xray не отдаёт онлайн-карту (policy.statsUserOnline выключен
        // в применённом конфиге) — собираем устройства из последних соединений,
        // группируя по IP без эфемерного порта.
        let mut devices: Vec<(String, u64, u64, Vec<String>)> = Vec::new();
        for row in rows {
            let host = crate::panel::accesslog::source_host(&row.from).to_string();
            let user = row.email.clone().unwrap_or_default();
            match devices.iter_mut().find(|(h, _, _, _)| *h == host) {
                Some(entry) => {
                    entry.1 += row.count;
                    entry.2 = entry.2.max(row.last_seen_ms);
                    if !user.is_empty() && !entry.3.contains(&user) {
                        entry.3.push(user);
                    }
                }
                None => devices.push((
                    host,
                    row.count,
                    row.last_seen_ms,
                    if user.is_empty() {
                        Vec::new()
                    } else {
                        vec![user]
                    },
                )),
            }
        }
        devices.sort_by_key(|(_, _, last_seen, _)| std::cmp::Reverse(*last_seen));
        out.push_str("<p class=\"muted\">xray не отдаёт карту онлайн-сессий — по последним соединениям, сгруппировано по устройству:</p>");
        out.push_str("<table><thead><tr><th>устройство</th><th>соединений</th><th>было активно</th><th>пользователи</th></tr></thead><tbody>");
        for (host, count, last_seen, users) in devices.iter().take(50) {
            let users_label = if users.is_empty() {
                "—".to_string()
            } else {
                users
                    .iter()
                    .map(|u| short_identity(Some(u)))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{} назад</td><td>{}</td></tr>",
                escape(host),
                count,
                human_age(snapshot.generated_at_ms, *last_seen),
                users_label,
            ));
        }
        out.push_str("</tbody></table>");
    } else {
        out.push_str("<p class=\"muted\">Онлайн-сессий не видно (нет данных API и лога).</p>");
    }
    if !snapshot.api_errors.is_empty() {
        out.push_str("<p class=\"muted small\">");
        for error in snapshot.api_errors.iter().take(4) {
            out.push_str(&format!("{}<br>", escape(error)));
        }
        out.push_str("</p>");
    }
    out
}

/// Метка тега аутбунда для строк состояния выхода.
fn tag_label(snapshot: &PanelStatus, tag: Option<&str>) -> String {
    match tag {
        None => "—".to_string(),
        Some(tag) => {
            for exit in snapshot.exits.iter().chain(snapshot.global.iter()) {
                if let Some(channel) = exit.channels.iter().find(|c| c.tag == tag) {
                    return format!("{tag} ({})", channel.kind.suffix());
                }
            }
            tag.to_string()
        }
    }
}

/// Человекочитаемая метка вида пути.
pub fn force_label(force: ForceMode) -> &'static str {
    match force {
        ForceMode::Auto => "перебор (auto)",
        ForceMode::Reality => "reality",
        ForceMode::Xhttp => "xhttp",
        ForceMode::Awg => "awg",
    }
}

/// Пользователь показывается усечённо: полный UUID/email не светим (spec).
/// Обе части экранируются — значение приходит из лога и может быть любым.
fn short_identity(value: Option<&str>) -> String {
    let Some(value) = value else {
        return "<span class=\"muted\">—</span>".to_string();
    };
    let stem = value.split('@').next().unwrap_or(value);
    let chars: Vec<char> = stem.chars().collect();
    if chars.len() <= 12 {
        return format!("<code>{}</code>", escape(stem));
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!(
        "<code title=\"только первые 6 и последние 4 символа\">{}…{}</code>",
        escape(&head),
        escape(&tail)
    )
}

fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

/// Заменить плейсхолдер носителя в сгенерированных формах.
pub fn inject_nonce(html: &str, nonce: &str) -> String {
    html.replace("{nonce}", nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fallback::write_snapshot;
    use crate::panel::accesslog::AccessTailer;
    use crate::panel::status::{collect, tests::snapshot, tests::state, tests::FakeApi};

    /// Реальные строки access-лога → строки списка подключений.
    fn rows_from_fixture(label: &str) -> Vec<crate::panel::accesslog::ConnRow> {
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/access-synthetic.log");
        let mut tailer = AccessTailer::new(&fixture, 50);
        tailer.poll();
        let _ = label;
        tailer.ring.rows().into_iter().cloned().collect()
    }

    fn status_for(label: &str, selection: Option<&str>, xhttp_alive: bool) -> PanelStatus {
        let state = state(label);
        write_snapshot(
            &state.panel.fallback_status_path,
            &snapshot(selection, xhttp_alive),
        )
        .unwrap();
        let mut api = FakeApi::new()
            .with("bi -json bal-se", r#"{"balancer":{"override":{"target":"se-xhttp"},"principleTarget":{"tag":["se-reality","se-xhttp"]}}}"#)
            .with("bi -json bal-fr", r#"{"balancer":{"override":{},"principleTarget":{"tag":["fr-xhttp"]}}}"#)
            .with("bi -json bal-auto", r#"{"balancer":{"override":{},"principleTarget":{"tag":[]}}}"#)
            .with("statsquery -pattern outbound>>>", r#"{"stat":[{"name":"outbound>>>se-xhttp>>>traffic>>>uplink","value":1048576},{"name":"outbound>>>se-xhttp>>>traffic>>>downlink","value":52428800}]}"#)
            .with("statsonlineiplist -all -include-traffic", r#"{"users":[{"email":"user-11-reality","ips":[{"ip":"192.0.2.10","last_seen":1798552000}],"traffic":{"uplink":10,"downlink":20}}]}"#)
            .with("statssys", r#"{"Uptime": 7200}"#);
        let status = collect(&state, &mut api, 1_798_552_060_000, 3 * 3600);
        std::fs::remove_file(&state.panel.fallback_status_path).ok();
        status
    }

    #[test]
    fn escapes_html_injection() {
        assert_eq!(
            escape("<script>alert('1')</script>"),
            "&lt;script&gt;alert(&#39;1&#39;)&lt;/script&gt;"
        );
        assert_eq!(escape("a&b\"c"), "a&amp;b&quot;c");
        // враждебные значения из лога не становятся разметкой
        let status = status_for("escape", Some("se-xhttp"), true);
        let rows = rows_from_fixture("escape");
        let html = conns(&status, &rows, 0);
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "инъекция в разметке"
        );
        assert!(html.contains("&lt;scrip"), "не экранировано: {html}");
        assert!(!html.contains("><scrip"), "сырой тег в разметке: {html}");
    }

    #[test]
    fn channels_fragment_shows_states_and_force() {
        let status = status_for("channels", Some("se-xhttp"), false);
        let rows: Vec<crate::panel::accesslog::ConnRow> = Vec::new();
        let html = channels(&status, None);
        assert!(html.contains("Выход se"));
        assert!(html.contains("Выход fr"));
        assert!(html.contains("bal-auto"));
        assert!(html.contains(">жив<"));
        assert!(html.contains(">мёртв<"));
        assert!(
            html.contains("1.0 МиБ / 50.0 МиБ"),
            "нет трафика по пути:\n{html}"
        );
        assert!(html.contains("перебор (auto)"));
        // fr закрепён за xhttp состоянием
        assert!(html.contains("xhttp</b>"));
        // предупреждение про расхождение bal-fr (контроллер хочет fr-xhttp, в xray пусто)
        assert!(html.contains("намерение контроллера (fr-xhttp) ≠ override xray (нет)"));
        // кнопки force ведут на action и содержат носитель
        assert!(html.contains("hx-post=\"action/force\""));
        assert!(html.contains("value=\"{nonce}\""));
        let injected = inject_nonce(&html, "abc123");
        assert!(injected.contains("value=\"abc123\""));
        assert!(!injected.contains("{nonce}"));
        let _ = rows;
    }

    #[test]
    fn conns_fragment_labels_directions() {
        let status = status_for("conns", Some("se-xhttp"), true);
        let rows = rows_from_fixture("conns");
        assert!(!rows.is_empty());
        let html = conns(&status, &rows, 3);
        // se-xhttp → выход se, путь xhttp
        assert!(html.contains("выход <b>se</b> · xhttp"), "{html}");
        // прямой выход и блокировка
        assert!(html.contains("напрямую (RU)"));
        assert!(html.contains("заблокирован"));
        // udp-сессия
        assert!(html.contains("<td>udp</td>"));
        // усечённый email: полный label не светится
        assert!(
            !html.contains("user-1-reality</code>"),
            "email показан целиком"
        );
        assert!(html.contains("user-1…lity"), "{html}");
        // счётчик нераспознанных строк и путь источника
        assert!(html.contains("нераспознанных строк лога: 3"));
        assert!(html.contains("/tmp/vpn-chain-panel-test.log"));
        // время в локальной зоне, причём ПОСЛЕДНЯЯ активность, а не первая
        assert!(
            html.contains("<b>17:00:06</b>"),
            "нет локального времени:\n{html}"
        );
        assert!(
            html.contains("первое соединение: 2026-12-29 17:00:00"),
            "нет первого времени"
        );
    }

    #[test]
    fn unknown_outbound_is_not_hidden() {
        let mut status = status_for("unknown", Some("se-xhttp"), true);
        status.exits[0].channels.clear();
        let rows = rows_from_fixture("unknown");
        let html = conns(&status, &rows, 0);
        // теги, которых нет среди путей, показываются как есть
        assert!(
            html.contains("se-awg") || html.contains("fr-reality"),
            "{html}"
        );
    }

    #[test]
    fn online_fragment_masks_identity() {
        let status = status_for("online", Some("se-xhttp"), true);
        let rows: Vec<crate::panel::accesslog::ConnRow> = Vec::new();
        let html = online(&status, &rows);
        assert!(html.contains("192.0.2.10"));
        assert!(html.contains("user-1…lity"), "{html}");
        assert!(!html.contains("user-11-reality</code>"));
    }

    #[test]
    fn online_falls_back_to_log_when_api_empty() {
        let mut status = status_for("online-fallback", Some("se-xhttp"), true);
        status.online.clear();
        let rows = rows_from_fixture("online-fallback");
        let html = online(&status, &rows);
        assert!(html.contains("не отдаёт карту онлайн-сессий"), "{html}");
        assert!(html.contains("203.0.113.7"));
    }

    /// Подсветка свежих строк: список должен выглядеть живым, а не «вчерашним».
    #[test]
    fn conns_highlight_fresh_rows() {
        let mut status = status_for("fresh", Some("se-xhttp"), true);
        let base = 1_798_553_000_000;
        status.generated_at_ms = base + 5_000;
        let row = |port: u64, at: u64| crate::panel::accesslog::ConnRow {
            first_seen_ms: at,
            last_seen_ms: at,
            count: 1,
            from: format!("192.0.2.5:{port}"),
            target: format!("tcp:h{port}.test:443"),
            inbound: Some("reality-in".to_string()),
            outbound: Some("se-reality".to_string()),
            accepted: true,
            email: None,
        };
        let rows = vec![row(1, base + 4_000), row(2, base - 60_000)];
        let html = conns(&status, &rows, 0);
        assert!(
            html.contains("class=\"ok-row fresh\""),
            "свежая строка не подсвечена"
        );
        assert!(html.contains(" 1 с<"), "нет возраста свежей строки: {html}");
        assert!(html.contains(" 1 м<"), "нет возраста старой строки: {html}");
        // старая строка — без подсветки
        assert_eq!(html.matches("ok-row fresh").count(), 1);
    }

    /// Онлайн-блок группирует соединения по устройству (IP без порта).
    #[test]
    fn online_groups_rows_by_device() {
        let mut status = status_for("group", Some("se-xhttp"), true);
        status.online.clear();
        let mk = |port: u64, target: &str, at: u64| crate::panel::accesslog::ConnRow {
            first_seen_ms: at,
            last_seen_ms: at,
            count: 1,
            from: format!("192.0.2.7:{port}"),
            target: target.to_string(),
            inbound: Some("reality-in".to_string()),
            outbound: Some("se-reality".to_string()),
            accepted: true,
            email: Some("user-9-reality".to_string()),
        };
        let rows = vec![
            mk(5001, "tcp:a.test:443", 1_798_553_000_000),
            mk(5002, "tcp:b.test:443", 1_798_553_100_000),
            mk(5003, "tcp:c.test:443", 1_798_553_200_000),
            crate::panel::accesslog::ConnRow {
                from: "198.51.100.9:6001".to_string(),
                ..mk(6001, "tcp:d.test:443", 1_798_553_050_000)
            },
        ];
        let html = online(&status, &rows);
        // три соединения одного устройства — одна строка с суммой
        assert!(
            html.contains("<code>192.0.2.7</code></td><td>3</td>"),
            "{html}"
        );
        assert_eq!(
            html.matches("192.0.2.7").count(),
            1,
            "устройство продублировано"
        );
        assert!(html.contains("<code>198.51.100.9</code></td><td>1</td>"));
        // сортировка: самое свежее устройство сверху
        let first = html.find("<tbody>").unwrap();
        assert!(html.find("192.0.2.7").unwrap() > first);
        assert!(html.find("192.0.2.7").unwrap() < html.find("198.51.100.9").unwrap());
        assert!(html.contains("user-9…lity"), "email не усечён: {html}");
    }

    #[test]
    fn page_polls_fragments_and_loads_local_assets_only() {
        let html = page("nonce123", 2);
        assert!(html.contains("hx-get=\"frag/channels\""));
        assert!(
            html.contains("hx-get=\"frag/conns\" hx-trigger=\"every 1000ms\""),
            "список должен опрашиваться чаще каналов: {html}"
        );
        assert!(html.contains("hx-get=\"frag/conns\""));
        assert!(html.contains("hx-trigger=\"every 2000ms\"")); // каналы
        assert!(html.contains("hx-trigger=\"every 1000ms\"")); // подключения
        assert!(html.contains("src=\"assets/htmx.min.js\""));
        assert!(html.contains("href=\"assets/panel.css\""));
        assert!(html.contains("content=\"nonce123\""));
        assert!(html.contains("lang=\"ru\""));
        // никаких внешних ресурсов: панель работает без CDN
        assert!(
            !html.contains("http://"),
            "внешняя ссылка в разметке: {html}"
        );
        assert!(
            !html.contains("https://"),
            "внешняя ссылка в разметке: {html}"
        );
        assert!(!html.contains("<script src=\"//"));
    }

    /// Ссылки только относительные: панель живёт и на loopback-руте, и под
    /// префиксом nginx (`/ctl-xxxx/`). Абсолютный путь под префиксом даёт 404.
    #[test]
    fn page_uses_relative_urls_only() {
        let html = page("n", 2);
        for forbidden in ["href=\"/", "src=\"/", "hx-get=\"/", "action=\"/"] {
            assert!(
                !html.contains(forbidden),
                "абсолютный путь в странице: {forbidden}"
            );
        }
        let frag = channels(&status_for("rel", Some("se-xhttp"), true), None);
        assert!(!frag.contains("action=\"/"), "абсолютный путь во фрагменте");
        assert!(frag.contains("action=\"action/force\""));
    }

    #[test]
    fn vendored_assets_are_present() {
        assert!(HTMX_JS.contains("htmx"), "htmx не впечатан");
        assert!(HTMX_JS.len() > 20_000);
        assert!(PANEL_CSS.contains("body"));
    }
}
