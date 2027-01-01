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

/// Обёртка фрагмента: сама себя опрашивает htmx-ом, пока вкладка открыта.
/// При переключении вкладки элемент заменяется, и его опрос прекращается.
///
/// `hx-swap="outerHTML"`: опрос заменяет сам элемент свежим фрагментом, а не
/// его содержимое — иначе новый .pane вкладывался бы внутрь старого и опрос
/// удваивался (поймано в браузере: два вложенных .pane после первого опроса).
fn pane(path: &str, interval_ms: u64, inner: &str) -> String {
    format!(
        "<div class=\"pane\" hx-get=\"{path}\" hx-trigger=\"every {interval_ms}ms\" hx-swap=\"outerHTML\">{inner}</div>"
    )
}

/// Каркас страницы: вкладки («Выходы», «Пины», «Пользователи», «Подключения», «Онлайн») и одна
/// область контента. Каждая вкладка грузит свой фрагмент, который дальше
/// опрашивает себя сам; переключение не перезагружает страницу.
pub fn page(nonce: &str, ttl_secs: u64) -> String {
    let _ = ttl_secs;
    format!(
        r##"<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="panel-nonce" content="{nonce}">
<title>vpn-chain — каналы и подключения</title>
<link rel="stylesheet" href="assets/panel.css">
<script src="assets/htmx.min.js"></script>
<script>try{{var t=localStorage.getItem("vpn-chain-theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t)}}catch(e){{}}</script>
</head><body>
<header class="top">
  <div class="brand"><span class="pulse" aria-hidden="true"></span><h1>vpn-chain</h1></div>
  <div class="top-right">
    <div class="top-meta">русский вход · панель наблюдения</div>
    <button id="theme-toggle" class="theme-btn" type="button" aria-label="Переключить тему" title="Переключить тему">☾</button>
  </div>
</header>
<nav class="tabs" role="tablist">
  <button class="tab" role="tab" aria-selected="false" data-tab="channels" hx-get="frag/channels" hx-target="#pane" hx-swap="innerHTML">Выходы</button>
  <button class="tab" role="tab" aria-selected="false" data-tab="pins" hx-get="frag/pins" hx-target="#pane" hx-swap="innerHTML">Пины</button>
  <button class="tab" role="tab" aria-selected="false" data-tab="users" hx-get="frag/users" hx-target="#pane" hx-swap="innerHTML">Пользователи</button>
  <button class="tab" role="tab" aria-selected="false" data-tab="conns" hx-get="frag/conns" hx-target="#pane" hx-swap="innerHTML">Подключения</button>
  <button class="tab" role="tab" aria-selected="false" data-tab="online" hx-get="frag/online" hx-target="#pane" hx-swap="innerHTML">Онлайн</button>
</nav>
<main>
<div id="pane" class="card"></div>
</main>
<noscript><p class="muted">Для автообновления нужен JS (htmx). Обновляйте страницу вручную.</p></noscript>
<script>
(function () {{
  var tabs = Array.prototype.slice.call(document.querySelectorAll(".tab"));
  function setActive(name) {{
    tabs.forEach(function (b) {{
      var on = b.dataset.tab === name;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    }});
  }}
  tabs.forEach(function (b) {{
    b.addEventListener("click", function () {{
      setActive(b.dataset.tab);
      history.replaceState(null, "", "#" + b.dataset.tab);
    }});
  }});
  // Тема: кнопка в шапке переключает светлую/тёмную и запоминает выбор
  // (localStorage "vpn-chain-theme"); без выбора тема системная (color-scheme
  // light dark). Shift+клик сбрасывает выбор — снова как в системе.
  var themeBtn = document.getElementById("theme-toggle");
  function systemDark() {{
    return !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  }}
  function effectiveTheme() {{
    var t = document.documentElement.getAttribute("data-theme");
    if (t === "light" || t === "dark") return t;
    return systemDark() ? "dark" : "light";
  }}
  function paintTheme() {{
    if (!themeBtn) return;
    var t = effectiveTheme();
    themeBtn.textContent = t === "dark" ? "☀" : "☾";
    themeBtn.setAttribute("aria-label", t === "dark" ? "включить светлую тему" : "включить тёмную тему");
    themeBtn.title = (t === "dark" ? "светлая тема" : "тёмная тема") + " · Shift+клик — как в системе";
  }}
  function storeTheme(value) {{
    try {{
      if (value) localStorage.setItem("vpn-chain-theme", value);
      else localStorage.removeItem("vpn-chain-theme");
    }} catch (e) {{}}
  }}
  if (themeBtn) {{
    themeBtn.addEventListener("click", function (ev) {{
      if (ev.shiftKey) {{
        document.documentElement.removeAttribute("data-theme");
        storeTheme(null);
      }} else {{
        var next = effectiveTheme() === "dark" ? "light" : "dark";
        document.documentElement.setAttribute("data-theme", next);
        storeTheme(next);
      }}
      paintTheme();
    }});
  }}
  if (window.matchMedia) {{
    var mq = window.matchMedia("(prefers-color-scheme: dark)");
    if (mq.addEventListener) mq.addEventListener("change", paintTheme);
  }}
  // Начальная вкладка: из хэша (#conns) либо «Выходы». Ждём DOMContentLoaded:
  // htmx (он в <head>) вешает обработчики клика на этом же событии раньше нас,
  // иначе первый программный клик уходит в пустоту.
  document.addEventListener("DOMContentLoaded", function () {{
    paintTheme();
    var start = (location.hash || "").replace(/^#/, "");
    if (!tabs.some(function (b) {{ return b.dataset.tab === start; }})) start = "channels";
    var btn = tabs.filter(function (b) {{ return b.dataset.tab === start; }})[0];
    if (btn) btn.click();
  }});
}})();
</script>
</body></html>"##
    )
}

/// Фрагмент «Каналы»: по выходу — очередь путей, статусы, force, счётчики.
pub fn channels(snapshot: &PanelStatus, rows: Option<&ExitRow>) -> String {
    let mut out = String::new();
    out.push_str("<div class=\"card-title\"><h2>Каналы выхода</h2>");
    out.push_str(&status_pills(snapshot));
    out.push_str("</div>");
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
    pane("frag/channels", ttl_ms(snapshot), &out)
}

/// Интервал опроса каналов/онлайна по TTL из состояния, мс.
fn ttl_ms(snapshot: &PanelStatus) -> u64 {
    ttl_ms_secs(snapshot.panel.status_ttl_secs)
}

fn ttl_ms_secs(ttl_secs: u64) -> u64 {
    ttl_secs.max(1).saturating_mul(1000)
}

fn status_pills(snapshot: &PanelStatus) -> String {
    let xray = if snapshot.xray_reachable {
        match snapshot.xray_uptime_secs {
            Some(secs) => format!(
                "<span class=\"pill ok\">xray активен · аптайм {}</span>",
                human_duration(secs)
            ),
            None => "<span class=\"pill ok\">xray активен</span>".to_string(),
        }
    } else {
        "<span class=\"pill dead\">xray недоступен</span>".to_string()
    };
    let stale = snapshot.panel.stale_after_secs;
    let controller = match snapshot.snapshot_age_secs {
        Some(age) if age > stale => {
            format!("<span class=\"pill warn\">снимок перебора устарел: {age} с назад</span>")
        }
        Some(age) => format!("<span class=\"pill ok\">снимок перебора: {age} с назад</span>"),
        None => {
            "<span class=\"pill warn\">снимка перебора нет (служба fallback?)</span>".to_string()
        }
    };
    format!("<div class=\"pills\">{xray}{controller}</div>")
}

fn exit_block(snapshot: &PanelStatus, exit: &ExitRow) -> String {
    let is_global = exit.exit.is_none();
    let name = exit.exit.as_deref().unwrap_or("bal-auto");
    let title = match &exit.exit {
        Some(exit_name) => format!("Выход {exit_name}"),
        None => "Перебор по умолчанию (bal-auto)".to_string(),
    };
    let mut out = String::new();
    out.push_str("<div class=\"exit\">");
    out.push_str("<div class=\"exit-head\"><div class=\"exit-title\">");
    out.push_str(&format!("<h3>{}</h3>", escape(&title)));
    out.push_str(&format!(
        "<span class=\"bal\">{}</span>",
        escape(&exit.balancer)
    ));
    if exit.exit.is_some() {
        out.push_str(&format!("<span class=\"chip\">пинов {}</span>", exit.pins));
    }
    out.push_str("</div>");
    // Сегментированный переключатель force (только для выходов, не для
    // глобального bal-auto: у него нет своего force).
    if !is_global {
        out.push_str(&force_switch(exit, name));
    }
    out.push_str("</div>");
    out.push_str(&format!(
        "<p class=\"exit-meta\">force <b>{}</b><span class=\"sep\">·</span>намерение <b>{}</b><span class=\"sep\">·</span>override xray <b>{}</b></p>",
        force_label(exit.force),
        tag_label(snapshot, exit.selection.as_deref()),
        tag_label(snapshot, exit.xray_override.as_deref()),
    ));
    if !exit.warnings.is_empty() || exit.diverged() {
        out.push_str("<ul class=\"warns\">");
        for warning in &exit.warnings {
            out.push_str(&format!("<li>⚠ {}</li>", escape(warning)));
        }
        if exit.diverged() {
            out.push_str("<li>⚠ намерение и фактический override различаются</li>");
        }
        out.push_str("</ul>");
    }
    if exit.channels.is_empty() {
        out.push_str("<p class=\"muted\">путей нет</p></div>");
        return out;
    }
    out.push_str("<div class=\"scroll\"><table class=\"channels\"><thead><tr><th>путь</th><th>статус</th><th class=\"num\">пробы</th><th>отклик</th><th class=\"num\">трафик ↑/↓</th></tr></thead><tbody>");
    for channel in &exit.channels {
        out.push_str(&channel_row_html(snapshot, channel));
    }
    out.push_str("</tbody></table></div></div>");
    out
}

/// Сегментированный переключатель force выхода: auto + каждый его путь.
fn force_switch(exit: &ExitRow, name: &str) -> String {
    let mut out = String::from("<div class=\"seg\" role=\"group\" aria-label=\"force\">");
    let is_auto = exit.force == ForceMode::Auto;
    out.push_str(&force_option(name, "auto", "auto", is_auto));
    for channel in &exit.channels {
        let kind = channel.kind.suffix();
        let active = crate::state::force_kind(exit.force) == Some(channel.kind);
        out.push_str(&force_option(name, kind, kind, active));
    }
    out.push_str("</div>");
    out
}

/// Одна кнопка сегментированного переключателя — своя форма (POST).
fn force_option(exit: &str, value: &str, label: &str, active: bool) -> String {
    let class = if active { "seg-btn active" } else { "seg-btn" };
    let pressed = if active { "true" } else { "false" };
    format!(
        "<form method=\"post\" action=\"action/force\" hx-post=\"action/force\" hx-swap=\"none\">\
         <input type=\"hidden\" name=\"exit\" value=\"{exit}\">\
         <input type=\"hidden\" name=\"force\" value=\"{value}\">\
         <input type=\"hidden\" name=\"nonce\" value=\"{{nonce}}\">\
         <button type=\"submit\" class=\"{class}\" aria-pressed=\"{pressed}\"{disabled}>{label}</button></form>",
        exit = escape(exit),
        value = escape(value),
        class = class,
        pressed = pressed,
        // нажатая кнопка disabled: повторный POST того же force бессмысленен
        disabled = if active { " disabled" } else { "" },
        label = escape(label),
    )
}

fn channel_row_html(snapshot: &PanelStatus, channel: &ChannelRow) -> String {
    let status = if !channel.probed {
        "<span class=\"badge unknown\">нет данных</span>".to_string()
    } else if channel.alive {
        "<span class=\"badge ok\">жив</span>".to_string()
    } else {
        "<span class=\"badge dead\">мёртв</span>".to_string()
    };
    let mut marks = Vec::new();
    if channel.selected {
        marks.push("<span class=\"mark sel\">выбран</span>");
    }
    if channel.active_in_xray {
        marks.push("<span class=\"mark\">в xray</span>");
    }
    if !channel.candidate {
        marks.push("<span class=\"mark off\">вне force</span>");
    }
    if channel.forced {
        marks.push("<span class=\"mark pin\">force</span>");
    }
    let probes = format!("↑{} ↓{}", channel.ok_streak, channel.fail_streak);
    let latency = match (channel.last_probe_ms, channel.last_probe_at_ms) {
        (Some(ms), Some(at)) => format!(
            "{} мс<div class=\"muted small\">{} назад</div>",
            ms,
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
                "<div class=\"err small\">{}</div>",
                escape(&truncate(e, 120))
            )
        })
        .unwrap_or_default();
    format!(
        "<tr class=\"ch {}\"><td><span class=\"kind kind-{}\">{}</span><div class=\"tag\">{}</div></td>\
         <td>{}<div class=\"marks\">{}</div></td>\
         <td class=\"num\">{}</td>\
         <td>{}{}</td>\
         <td class=\"num traffic\">{} / {}</td></tr>",
        if !channel.probed {
            "unknown"
        } else if channel.alive {
            "alive"
        } else {
            "dead"
        },
        channel.kind.suffix(),
        channel.kind.suffix(),
        escape(&channel.tag),
        status,
        marks.join(" "),
        probes,
        latency,
        error,
        human_bytes(channel.up),
        human_bytes(channel.down),
    )
}

/// Фрагмент «Подключения»: бегущий список из access-лога.
pub fn conns(snapshot: &PanelStatus, rows: &[ConnRow], skipped: u64) -> String {
    let mut out = String::new();
    out.push_str("<div class=\"card-title\"><h2>Подключения</h2>");
    out.push_str(&format!(
        "<div class=\"meta\">{} · {} · буфер {} записей · без истории</div>",
        escape(&snapshot.access.path.display().to_string()),
        if snapshot.access.exists {
            format!("размер {}", human_bytes(snapshot.access.size_bytes))
        } else {
            "файла лога ещё нет".to_string()
        },
        snapshot.panel.ring_size,
    ));
    out.push_str("</div>");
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
        return pane("frag/conns", ttl_ms(snapshot) / 2, &out);
    }
    out.push_str("<div class=\"scroll\"><table class=\"conns\"><thead><tr><th>активность</th><th>источник</th><th>прото</th><th>назначение</th><th>куда</th><th>пользователь</th><th class=\"num\">×</th></tr></thead><tbody>");
    for row in rows {
        let age = human_age(snapshot.generated_at_ms, row.last_seen_ms);
        // подсветка: строка жила меньше 10 с — видно, что список живой
        let fresh = if snapshot.generated_at_ms.saturating_sub(row.last_seen_ms) < 10_000 {
            " fresh"
        } else {
            ""
        };
        out.push_str(&format!(
            "<tr class=\"{row_class}{fresh}\"><td class=\"when\" title=\"первое соединение: {first}\"><b>{clock}</b><span class=\"muted small\"> {age}</span></td>\
             <td><code class=\"src\">{from}</code></td>\
             <td><span class=\"chip proto proto-{proto}\">{proto}</span></td>\
             <td><code class=\"dst\">{dst}</code></td>\
             <td>{direction}</td>\
             <td>{user}</td>\
             <td class=\"num\">{count}</td></tr>",
            row_class = if row.accepted { "ok-row" } else { "dead-row" },
            fresh = fresh,
            first = format_hms(row.first_seen_ms, snapshot.local_offset_secs),
            clock = format_clock(row.last_seen_ms, snapshot.local_offset_secs),
            age = age,
            from = escape(&row.from),
            proto = row.proto(),
            dst = escape(&row.target_display()),
            direction = direction_label(snapshot, row),
            user = short_identity(row.email.as_deref()),
            count = row.count,
        ));
    }
    out.push_str("</tbody></table></div>");
    pane("frag/conns", ttl_ms(snapshot) / 2, &out)
}

/// Куда ушёл запрос: выход+путь / напрямую / заблокирован / неизвестный тег.
pub fn direction_label(snapshot: &PanelStatus, row: &ConnRow) -> String {
    let Some(outbound) = row.outbound.as_deref() else {
        return if row.accepted {
            "<span class=\"pill dir unknown\">не указан</span>".to_string()
        } else {
            "<span class=\"pill dir dead\">отказ</span>".to_string()
        };
    };
    match outbound {
        "direct" => "<span class=\"pill dir direct\">напрямую (RU)</span>".to_string(),
        "block" => "<span class=\"pill dir dead\">заблокирован</span>".to_string(),
        "dns" => "<span class=\"pill dir direct\">DNS входа</span>".to_string(),
        "api" => "<span class=\"pill dir unknown\">служебный API</span>".to_string(),
        other => {
            for exit in &snapshot.exits {
                if let Some(channel) = exit.channels.iter().find(|c| c.tag == other) {
                    let mark = if channel.probed && !channel.alive {
                        " <span class=\"dead\">(мёртв)</span>"
                    } else {
                        ""
                    };
                    return format!(
                        "<span class=\"pill dir route\">выход <b>{}</b> · {}{mark}</span>",
                        escape(&channel.exit),
                        channel.kind.suffix(),
                    );
                }
            }
            format!("<span class=\"pill dir unknown\">{}</span>", escape(other))
        }
    }
}

/// Уведомление под заголовком вкладки «Пины» (итог действия add/remove).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinNotice {
    /// true — действие применено, false — отклонено (причина в тексте).
    pub ok: bool,
    pub text: String,
}

/// Фрагмент «Пины» по снимку панели (периодический опрос вкладки).
pub fn pins(snapshot: &PanelStatus) -> String {
    let exits: Vec<String> = snapshot
        .exits
        .iter()
        .filter_map(|row| row.exit.clone())
        .collect();
    pins_view(&snapshot.pins, &exits, None)
}

/// Вкладка «Пины»: список строгих пинов, форма закрепления и снятие.
/// `exits` — имена выходов состояния (варианты выбора для формы).
pub fn pins_view(
    pins: &[crate::state::Pin],
    exits: &[String],
    notice: Option<PinNotice>,
) -> String {
    let mut out = String::new();
    out.push_str("<div class=\"card-title\"><h2>Пины адресов</h2>");
    out.push_str(&format!(
        "<span class=\"meta\">домен → выход · всего {} · трафик идёт только через закреплённый выход</span>",
        pins.len()
    ));
    out.push_str("</div>");
    if let Some(note) = &notice {
        let class = if note.ok { "notice ok" } else { "notice warn" };
        out.push_str(&format!(
            "<p class=\"{class}\">{} {}</p>",
            if note.ok { "✓" } else { "⚠" },
            escape(&note.text)
        ));
    }
    out.push_str(
        "<p class=\"muted small\">Домен или суффикс: без префикса добавляется <code>domain:</code> \
         (домен и поддомены). Явные префиксы xray — <code>full:</code>, <code>keyword:</code>, \
         <code>regexp:</code> — сохраняются как есть. Выход пина меняется в его строке \
         (список выходов) — это одна замена routing. Пин применяется к правилам роутинга \
         живьём (<code>xray api adrules</code>), без перезапуска xray.</p>",
    );
    // Форма закрепления нового домена за выходом.
    out.push_str(
        "<form class=\"pin-form\" method=\"post\" action=\"action/pin-add\" hx-post=\"action/pin-add\" \
         hx-target=\"#pane\" hx-swap=\"innerHTML\">\
         <input type=\"hidden\" name=\"nonce\" value=\"{nonce}\">\
         <input type=\"text\" name=\"domain\" placeholder=\"domain:example.com\" required \
         maxlength=\"255\" autocomplete=\"off\" spellcheck=\"false\" aria-label=\"домен\">\
         <select name=\"exit\" aria-label=\"выход\">",
    );
    if exits.is_empty() {
        out.push_str("<option value=\"\">выходов нет</option>");
    }
    for exit in exits {
        out.push_str(&format!(
            "<option value=\"{}\">{}</option>",
            escape(exit),
            escape(exit)
        ));
    }
    out.push_str(
        "</select><button type=\"submit\" class=\"btn primary\">Закрепить</button></form>",
    );
    if pins.is_empty() {
        out.push_str("<p class=\"muted\">Пинов нет: ни один домен не закреплён за выходом.</p>");
        return pane_static(&out);
    }
    out.push_str(
        "<div class=\"scroll\"><table class=\"pins\"><thead><tr><th>домен</th><th>выход</th>\
         <th class=\"num\">снять</th></tr></thead><tbody>",
    );
    for pin in pins {
        out.push_str(&format!(
            "<tr><td class=\"pin-domain\"><code>{domain}</code></td>\
             <td>{exit_form}</td>\
             <td class=\"num\"><form method=\"post\" action=\"action/pin-remove\" \
             hx-post=\"action/pin-remove\" hx-target=\"#pane\" hx-swap=\"innerHTML\">\
             <input type=\"hidden\" name=\"nonce\" value=\"{{nonce}}\">\
             <input type=\"hidden\" name=\"domain\" value=\"{domain}\">\
             <button type=\"submit\" class=\"btn ghost danger\" title=\"Снять пин\">×</button>\
             </form></td></tr>",
            domain = escape(&pin.domain),
            exit_form = pin_exit_form(pin, exits),
        ));
    }
    out.push_str("</tbody></table></div>");
    pane_static(&out)
}

/// Уведомление над таблицей (тот же приём, что у пинов).
pub struct Notice {
    pub ok: bool,
    pub text: String,
}

/// Контекст вкладки «Пользователи».
pub struct UsersPanel {
    /// Результат последнего действия (или причина отказа).
    pub notice: Option<Notice>,
    /// Сколько операций над учётками не применено к живому входу. `None` —
    /// применение из панели не настроено (`panel serve` без `--config`).
    pub pending: Option<usize>,
    /// Можно ли нажать «применить» (есть `--config`).
    pub apply_enabled: bool,
    /// Настроен ли AWG-вход: без него состояние с пользователями невалидно.
    pub awg_ready: bool,
}

/// Вкладка «Пользователи»: список учёток, добавление, отзыв и выдача
/// параметров подключения. Фрагмент статичный (без самоопроса): действия
/// возвращают свежую таблицу, а опрос перезаписал бы открытый блок параметров.
pub fn users_view(users: &[crate::state::User], panel: UsersPanel) -> String {
    let mut out = String::new();
    out.push_str(r##"<div class="card-title"><h2>Пользователи</h2>"##);
    out.push_str(&format!(
        r##"<span class="meta">{} · одна учётка = одно устройство на каждый вход</span>"##,
        users.len()
    ));
    out.push_str("</div>");
    if let Some(note) = &panel.notice {
        let class = if note.ok { "notice ok" } else { "notice warn" };
        let mark = if note.ok { "✓" } else { "⚠" };
        out.push_str(&format!(
            r##"<p class="{class}">{mark} {}</p>"##,
            escape(&note.text)
        ));
    }
    if !panel.awg_ready {
        out.push_str(
            r##"<p class="notice warn">⚠ Параметры AWG-входа (entrance.awg) не заданы: состояние \
             с пользователями без них невалидно, добавление недоступно.</p>"##,
        );
    }
    out.push_str(&users_pending(&panel));
    // Форма добавления: identity генерируются на сервере, приватный ключ
    // клиента в состояние не попадает.
    let disabled = if panel.awg_ready { "" } else { " disabled" };
    out.push_str(&format!(
        r##"<form class="pin-form" method="post" action="action/user-add" \
         hx-post="action/user-add" hx-target="#pane" hx-swap="innerHTML">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="text" name="name" placeholder="имя учётки (устройство)" required \
         maxlength="64" autocomplete="off" spellcheck="false" aria-label="имя пользователя">\
         <input type="text" name="public_key" placeholder="опционально: публичный ключ клиента" \
         maxlength="64" autocomplete="off" spellcheck="false" aria-label="публичный ключ AWG">\
         <button type="submit" class="btn primary"{disabled}>Добавить</button></form>"##,
    ));
    if users.is_empty() {
        out.push_str(r##"<p class="muted">Учётных записей нет.</p>"##);
        return pane_static(&out);
    }
    out.push_str(
        r##"<div class="scroll"><table class="users"><thead><tr><th class="num">id</th>\
         <th>имя</th><th>статус</th><th>адрес AWG</th><th>Reality</th><th>подписка</th>\
         <th class="num">удалить</th></tr></thead><tbody>"##,
    );
    for user in users {
        out.push_str(&users_row(user));
    }
    out.push_str("</tbody></table></div>");
    out.push_str(
        r##"<p class="muted small">Готовый конфиг AmneziaWG с ключом, сгенерированным на сервере, \
         выдаёт только CLI (<code>vpn-chain awg client</code>) — это ротация identity. \
         Правки ниже меняют <code>state.json</code>; к живому входу они применяются кнопкой выше.</p>"##,
    );
    pane_static(&out)
}

/// Баннер неприменённых изменений + кнопка применения (или объяснение, почему
/// кнопки нет).
fn users_pending(panel: &UsersPanel) -> String {
    match panel.pending {
        Some(count) if count > 0 => {
            let mut out = format!(
                r##"<p class="notice warn">⚠ {} не применено к живому входу: xray и AWG работают \
                 со старым набором учётных записей.</p>"##,
                pending_words(count)
            );
            if panel.apply_enabled {
                out.push_str(
                    r##"<form class="pin-form" method="post" action="action/users-apply" \
                     hx-post="action/users-apply" hx-target="#pane" hx-swap="innerHTML" \
                     hx-confirm="Применить конфиг? Активные сессии будут сброшены (~2 с).">\
                     <input type="hidden" name="nonce" value="{nonce}">\
                     <button type="submit" class="btn primary">Применить к входу</button>\
                     <span class="muted small">рендер → <code>xray run -test</code> → замена файла → \
                     рестарт юнита → <code>awg apply</code></span></form>"##,
                );
            }
            out
        }
        Some(_) => r##"<p class="muted small">Конфиг соответствует состоянию.</p>"##.to_string(),
        None => {
            r##"<p class="muted small">Применение из панели не настроено (<code>panel serve</code> \
         без <code>--config</code>): меняется только состояние, конфиг применяй CLI.</p>"##
                .to_string()
        }
    }
}

/// «2 изменения», «5 изменений» — чтобы не писать «2 изменения изменения».
fn pending_words(count: usize) -> String {
    let word = match count % 100 {
        11..=14 => "изменений",
        _ => match count % 10 {
            1 => "изменение",
            2..=4 => "изменения",
            _ => "изменений",
        },
    };
    format!("{count} {word}")
}

/// Строка таблицы пользователя + строка с блоком параметров под ней.
fn users_row(user: &crate::state::User) -> String {
    let id = user.id;
    let name = escape(&user.name);
    let badge = if user.enabled {
        r##"<span class="badge ok">включена</span>"##
    } else {
        r##"<span class="badge dead">отключена</span>"##
    };
    let (toggle, toggle_label) = if user.enabled {
        ("action/user-disable", "Отключить")
    } else {
        ("action/user-enable", "Включить")
    };
    let sub = match &user.sub_token {
        Some(_) => r##"<span class="badge ok">выдана</span>"##,
        None => r##"<span class="badge unknown">нет</span>"##,
    };
    format!(
        r##"<tr><td class="num">{id}</td>\
         <td><span class="user-name">{name}</span>{rename}</td>\
         <td>{badge}\
         <form class="inline" method="post" action="{toggle}" hx-post="{toggle}" \
         hx-target="#pane" hx-swap="innerHTML">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="hidden" name="user" value="{id}">\
         <button type="submit" class="btn ghost">{toggle_label}</button></form></td>\
         <td><code>{addr}</code></td>\
         <td><code>user-{id}-reality</code><div class="tag"><code>{uuid}</code></div></td>\
         <td>{sub}\
         <form class="inline" method="post" action="action/user-sub" hx-post="action/user-sub" \
         hx-target="#up-{id}" hx-swap="innerHTML">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="hidden" name="user" value="{id}">\
         <button type="submit" class="btn ghost">подписка</button></form>\
         <form class="inline" method="post" action="action/user-token-reset" \
         hx-post="action/user-token-reset" hx-target="#up-{id}" hx-swap="innerHTML">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="hidden" name="user" value="{id}">\
         <button type="submit" class="btn ghost" title="старый URL перестанет работать">новый токен</button></form></td>\
         <td class="num"><form class="inline" method="post" action="action/user-remove" \
         hx-post="action/user-remove" hx-target="#pane" hx-swap="innerHTML" \
         hx-confirm="Удалить учётку {name}? Выданные ссылки перестанут работать.">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="hidden" name="user" value="{id}">\
         <button type="submit" class="btn ghost danger" title="Удалить учётку">×</button></form></td></tr>\
         <tr class="params-row"><td colspan="7">\
         <button type="button" class="btn ghost" hx-get="frag/user-params?user={id}" \
         hx-target="#up-{id}" hx-swap="innerHTML">параметры подключения</button>\
         <div class="uparams" id="up-{id}"></div></td></tr>"##,
        rename = user_rename_form(user),
        addr = escape(&user.awg_address.to_string()),
        uuid = escape(&short_uuid(&user.reality_uuid)),
    )
}

/// Инлайн-переименование в строке (identity не трогаются).
fn user_rename_form(user: &crate::state::User) -> String {
    format!(
        r##"<form class="inline rename" method="post" action="action/user-rename" \
         hx-post="action/user-rename" hx-target="#pane" hx-swap="innerHTML">\
         <input type="hidden" name="nonce" value="{{nonce}}">\
         <input type="hidden" name="user" value="{id}">\
         <input type="text" name="name" value="{name}" maxlength="64" required \
         autocomplete="off" spellcheck="false" aria-label="новое имя">\
         <button type="submit" class="btn ghost">имя</button></form>"##,
        id = user.id,
        name = escape(&user.name),
    )
}

/// UUID без хвоста: в таблице достаточно начала, полный — в параметрах.
fn short_uuid(uuid: &str) -> String {
    let head: String = uuid.chars().take(8).collect();
    if uuid.chars().count() > 8 {
        format!("{head}…")
    } else {
        head
    }
}

/// Блок параметров подключения под строкой таблицы. `link` — vless-ссылка,
/// `awg` — параметры AWG-входа (None — вход не настроен или ключи не сошлись),
/// `sub` — (публичный URL, текст подписки): текст показывается тот же, что
/// отдаёт `GET /sub/<token>`, чтобы сверка не требовала выхода наружу.
pub fn user_params(
    user: &crate::state::User,
    link: Option<&str>,
    awg: Option<&str>,
    sub: Option<(&str, &str)>,
    note: Option<&str>,
) -> String {
    let mut out = format!(
        r##"<div class="card-title small"><h3>Параметры подключения · {}</h3></div>"##,
        escape(&user.name)
    );
    if let Some(note) = note {
        out.push_str(&format!(
            r##"<p class="notice warn">⚠ {}</p>"##,
            escape(note)
        ));
    }
    if let Some(link) = link {
        out.push_str(
            r##"<p class="muted small">VLESS + Reality (вставить в клиент как ссылку):</p>"##,
        );
        out.push_str(&textarea(link, 3, "ссылка vless"));
    }
    if let Some(awg) = awg {
        out.push_str(r##"<p class="muted small">AmneziaWG 3.1 (ключи генерирует клиент):</p>"##);
        out.push_str(&textarea(awg, 9, "параметры AWG"));
    }
    match sub {
        Some((url, text)) => {
            out.push_str(
                r##"<p class="muted small">Ссылка-подписка (отдаёт то же, отзывается \
                 «новым токеном»):</p>"##,
            );
            out.push_str(&textarea(url, 2, "URL подписки"));
            out.push_str(&textarea(text, 12, "текст подписки"));
        }
        None => out.push_str(
            r##"<p class="muted small">Подписка не выпускалась: нажми «подписка», чтобы \
             создать токен и URL.</p>"##,
        ),
    }
    out
}

/// Readonly-поле для копирования: выделяется кликом, JS не нужен.
fn textarea(value: &str, rows: u32, label: &str) -> String {
    format!(
        r##"<textarea class="copy" rows="{rows}" readonly spellcheck="false" \
         aria-label="{label}">{}</textarea>"##,
        escape(value),
    )
}

/// Форма смены выхода пина в строке: select с выходами, отправка на `change`
/// (один POST `action/pin-move`, одна замена routing — без снятия и повторного
/// закрепления). Текущий выход выделен `selected`; если его нет в списке
/// выходов (состояние правили руками), он всё равно попадает в опции, чтобы
/// select не показывал чужое значение.
fn pin_exit_form(pin: &crate::state::Pin, exits: &[String]) -> String {
    let mut out = String::new();
    out.push_str(
        "<form class=\"pin-exit-form\" method=\"post\" action=\"action/pin-move\" \
         hx-post=\"action/pin-move\" hx-trigger=\"change\" hx-target=\"#pane\" hx-swap=\"innerHTML\">\
         <input type=\"hidden\" name=\"nonce\" value=\"{nonce}\">",
    );
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"domain\" value=\"{}\">",
        escape(&pin.domain)
    ));
    out.push_str(&format!(
        "<select name=\"exit\" class=\"pin-exit\" aria-label=\"выход пина {}\">",
        escape(&pin.domain)
    ));
    let mut options: Vec<&str> = exits.iter().map(String::as_str).collect();
    if !options.iter().any(|e| *e == pin.exit) {
        options.insert(0, pin.exit.as_str());
    }
    for exit in options {
        let selected = if exit == pin.exit { " selected" } else { "" };
        out.push_str(&format!(
            "<option value=\"{0}\"{1}>{0}</option>",
            escape(exit),
            selected
        ));
    }
    out.push_str("</select></form>");
    out
}

/// Обёртка неопрашиваемого фрагмента (вкладка «Пины»): пины меняются только
/// действиями оператора, поэтому опрос не нужен — иначе он затирал бы
/// уведомление об итоге действия через `status_ttl_secs` секунд.
fn pane_static(inner: &str) -> String {
    format!("<div class=\"pane\">{inner}</div>")
}

/// Фрагмент «Онлайн»: пользователи и их адреса.
pub fn online(snapshot: &PanelStatus, rows: &[ConnRow]) -> String {
    let mut out = String::new();
    out.push_str("<div class=\"card-title\"><h2>Онлайн</h2></div>");
    if !snapshot.online.is_empty() {
        out.push_str("<div class=\"scroll\"><table><thead><tr><th>пользователь</th><th>адреса источника</th><th class=\"num\">трафик ↑/↓</th></tr></thead><tbody>");
        for user in &snapshot.online {
            out.push_str(&format!(
                "<tr><td>{}</td><td><code>{}</code></td><td class=\"num\">{} / {}</td></tr>",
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
        out.push_str("</tbody></table></div>");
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
        out.push_str("<div class=\"scroll\"><table><thead><tr><th>устройство</th><th class=\"num\">соединений</th><th>было активно</th><th>пользователи</th></tr></thead><tbody>");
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
                "<tr><td><code>{}</code></td><td class=\"num\">{}</td><td>{} назад</td><td>{}</td></tr>",
                escape(host),
                count,
                human_age(snapshot.generated_at_ms, *last_seen),
                users_label,
            ));
        }
        out.push_str("</tbody></table></div>");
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
    pane("frag/online", ttl_ms(snapshot), &out)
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
        // udp-сессия (чип транспорта)
        assert!(
            html.contains("proto-udp\">udp<"),
            "нет чипа транспорта: {html}"
        );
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
            html.contains("<code>192.0.2.7</code></td><td class=\"num\">3</td>"),
            "{html}"
        );
        assert_eq!(
            html.matches("192.0.2.7").count(),
            1,
            "устройство продублировано"
        );
        assert!(html.contains("<code>198.51.100.9</code></td><td class=\"num\">1</td>"));
        // сортировка: самое свежее устройство сверху
        let first = html.find("<tbody>").unwrap();
        assert!(html.find("192.0.2.7").unwrap() > first);
        assert!(html.find("192.0.2.7").unwrap() < html.find("198.51.100.9").unwrap());
        assert!(html.contains("user-9…lity"), "email не усечён: {html}");
    }

    #[test]
    fn page_has_tabs_and_loads_local_assets_only() {
        let html = page("nonce123", 2);
        // вкладки, каждая тянет свой фрагмент в общую область #pane
        for tab in ["channels", "pins", "conns", "online"] {
            assert_eq!(
                html.matches(&format!("data-tab=\"{tab}\"")).count(),
                1,
                "нет вкладки {tab}: {html}"
            );
            assert!(
                html.contains(&format!("hx-get=\"frag/{tab}\"")),
                "вкладка {tab} не тянет фрагмент: {html}"
            );
        }
        assert!(html.contains("hx-target=\"#pane\""));
        assert!(html.contains("id=\"pane\""));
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

    /// Фрагмент сам себя опрашивает: при переключении вкладки элемент
    /// заменяется и старый опрос прекращается. Список — вдвое чаще каналов.
    #[test]
    fn fragments_poll_themselves() {
        let status = status_for("poll", Some("se-xhttp"), true);
        let rows = rows_from_fixture("poll");
        let ch = channels(&status, None);
        assert!(
            ch.starts_with(
                "<div class=\"pane\" hx-get=\"frag/channels\" hx-trigger=\"every 2000ms\" hx-swap=\"outerHTML\""
            ),
            "каналы не опрашиваются: {ch:.200}"
        );
        let co = conns(&status, &rows, 0);
        assert!(
            co.starts_with(
                "<div class=\"pane\" hx-get=\"frag/conns\" hx-trigger=\"every 1000ms\" hx-swap=\"outerHTML\""
            ),
            "список не опрашивается чаще каналов: {co:.200}"
        );
        let on = online(&status, &rows);
        assert!(on.starts_with(
            "<div class=\"pane\" hx-get=\"frag/online\" hx-trigger=\"every 2000ms\" hx-swap=\"outerHTML\""
        ));
        // outerHTML обязателен: с innerHTML новый .pane вкладывался бы в старый
        // и опрос удваивался (проверено в браузере на живом входе).
        for frag in [&ch, &co, &on] {
            assert!(frag.contains("hx-swap=\"outerHTML\""));
        }
        // «Пины» не опрашиваются: пины меняются только действиями оператора,
        // а опрос затирал бы уведомление об итоге действия через TTL.
        let pi = pins(&status);
        assert!(pi.starts_with("<div class=\"pane\">"), "{pi:.120}");
        // опроса нет: ни hx-get на фрагмент, ни триггера every (hx-trigger="change"
        // у select смены выхода — это действие оператора, а не опрос)
        assert!(!pi.contains("hx-get=\"frag/pins\""));
        assert!(!pi.contains("every "));
    }

    /// Кнопка явной смены темы: по умолчанию системная (color-scheme
    /// light dark + light-dark()), выбор хранится в localStorage; медиа-запроса
    /// prefers-color-scheme в CSS больше нет — за него отвечает color-scheme.
    #[test]
    fn page_has_theme_toggle() {
        let html = page("nonce123", 2);
        assert!(html.contains("id=\"theme-toggle\""));
        assert!(html.contains("class=\"theme-btn\""));
        assert!(html.contains("vpn-chain-theme"));
        assert!(html.contains("data-theme"));
        // ранний скрипт в <head> ставит тему до отрисовки (без мигания)
        let head_end = html.find("</head>").unwrap();
        let head = &html[..head_end];
        assert!(
            head.contains("localStorage.getItem(\"vpn-chain-theme\")"),
            "тема должна ставиться в <head>: {head}"
        );
        // Shift+клик сбрасывает выбор к системной теме
        assert!(html.contains("ev.shiftKey"));
        assert!(PANEL_CSS.contains("light-dark("));
        assert!(PANEL_CSS.contains(":root[data-theme=\"light\"]"));
        assert!(PANEL_CSS.contains(":root[data-theme=\"dark\"]"));
        assert!(!PANEL_CSS.contains("@media (prefers-color-scheme"));
        assert!(PANEL_CSS.contains(".theme-btn"));
    }

    /// Вкладка «Пины»: форма закрепления, список с удалением, уведомления,
    /// экранирование значений из состояния.
    #[test]
    fn pins_view_renders_form_list_and_escapes() {
        use crate::state::Pin;
        let pins = vec![
            Pin {
                domain: "domain:chatgpt.com".to_string(),
                exit: "se".to_string(),
            },
            Pin {
                domain: "<script>alert(1)</script>".to_string(),
                exit: "fr".to_string(),
            },
        ];
        let exits = vec!["se".to_string(), "fr".to_string()];
        let html = pins_view(
            &pins,
            &exits,
            Some(PinNotice {
                ok: true,
                text: "пин закреплён".to_string(),
            }),
        );
        assert!(html.contains("Пины адресов"));
        assert!(html.contains("всего 2"));
        // форма добавления: POST на action/pin-add, выбор выхода, носитель
        assert!(html.contains("action=\"action/pin-add\""));
        assert!(html.contains("hx-post=\"action/pin-add\""));
        assert!(html.contains("hx-target=\"#pane\""));
        assert!(html.contains("name=\"domain\""));
        assert!(html.contains("<select name=\"exit\""));
        assert!(html.contains("<option value=\"se\">se</option>"));
        assert!(html.contains("<option value=\"fr\">fr</option>"));
        assert!(html.contains("value=\"{nonce}\""));
        // строка пина: домен, выход, форма снятия
        assert!(html.contains("domain:chatgpt.com"));
        assert!(html.contains("action=\"action/pin-remove\""));
        assert!(html.contains("name=\"domain\" value=\"domain:chatgpt.com\""));
        // смена выхода в строке: select с выходами, отправка по change
        assert!(html.contains("action=\"action/pin-move\""));
        assert!(html.contains("hx-post=\"action/pin-move\""));
        assert!(html.contains("hx-trigger=\"change\""));
        assert!(html.contains("<select name=\"exit\" class=\"pin-exit\""));
        assert!(html.contains("<option value=\"se\" selected>se</option>"));
        assert!(html.contains("<option value=\"fr\">fr</option>"));
        assert!(html.contains("class=\"notice ok\">✓ пин закреплён</p>"));
        // враждебный домен не становится разметкой
        assert!(!html.contains("<script>alert(1)</script>"), "{html}");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        // ошибка — жёлтое уведомление
        let rejected = pins_view(
            &pins,
            &exits,
            Some(PinNotice {
                ok: false,
                text: "пин не добавлен: дубль".to_string(),
            }),
        );
        assert!(rejected.contains("class=\"notice warn\">⚠ пин не добавлен: дубль</p>"));
        // выход пина не из списка выходов (состояние правили руками) —
        // всё равно попадает в опции, чтобы select не показывал чужое значение
        let orphan = pins_view(
            &[Pin {
                domain: "domain:orphan.example".to_string(),
                exit: "zz".to_string(),
            }],
            &exits,
            None,
        );
        assert!(
            orphan.contains("<option value=\"zz\" selected>zz</option>"),
            "{orphan}"
        );
        // пустой список
        let empty = pins_view(&[], &exits, None);
        assert!(empty.contains("Пинов нет"));
        assert!(empty.starts_with("<div class=\"pane\">"));
        // нет выходов — форма не предлагает пустой select
        let no_exits = pins_view(&[], &[], None);
        assert!(no_exits.contains("выходов нет"));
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
