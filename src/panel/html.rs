//! HTML-слой панели: страница и фрагменты для htmx (серверный рендер).
//!
//! Все внешние строки (назначения из лога, теги, ошибки xray) экранируются —
//! в access-логе может оказаться что угодно, вплоть до `<script>`.

use crate::panel::accesslog::{
    format_clock, format_hms, human_age, human_bytes, human_duration, ConnRow,
};
use crate::panel::status::{ChannelRow, ExitRow, PanelStatus, SysInfo};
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

/// JS страницы: тема, вкладки (мышь и клавиатура), счётчики из сводки,
/// копирование, диалог подтверждения, фильтр соединений. Впечатан, внешних
/// запросов нет.
const PAGE_JS: &str = r##"(function () {
  var doc = document, root = doc.documentElement;
  function $(sel) { return doc.querySelector(sel); }
  function $all(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }

  /* тема: Авто = системная, Светлая/Тёмная = явный выбор (localStorage) */
  var THEME_KEY = "vpn-chain-theme";
  function storedTheme() { try { return localStorage.getItem(THEME_KEY); } catch (e) { return null; } }
  function saveTheme(v) {
    try { if (v) localStorage.setItem(THEME_KEY, v); else localStorage.removeItem(THEME_KEY); } catch (e) {}
  }
  function applyTheme(v) {
    if (v === "light" || v === "dark") root.setAttribute("data-theme", v);
    else root.removeAttribute("data-theme");
    $all(".theme-seg .seg-btn").forEach(function (b) {
      var on = (b.getAttribute("data-theme-set") || "auto") === (v || "auto");
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  $all(".theme-seg .seg-btn").forEach(function (b) {
    b.addEventListener("click", function () {
      var v = b.getAttribute("data-theme-set");
      saveTheme(v === "auto" ? null : v);
      applyTheme(v);
    });
  });
  applyTheme(storedTheme());

  /* тост: короткие подтверждения действий */
  var toast = $("#toast"), toastTimer = null;
  function say(msg) {
    if (!toast || !msg) return;
    toast.textContent = msg;
    toast.classList.add("show");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toast.classList.remove("show"); }, 2600);
  }

  /* вкладки: активная, счётчики, видимость панели фильтров */
  var tabs = $all(".tab");
  function setActive(name) {
    tabs.forEach(function (b) {
      var on = b.getAttribute("data-tab") === name;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    var tools = $("#ctools");
    if (tools) tools.hidden = name !== "conns";
  }
  tabs.forEach(function (b, i) {
    b.addEventListener("click", function () {
      setActive(b.getAttribute("data-tab"));
      try { history.replaceState(null, "", "#" + b.getAttribute("data-tab")); } catch (e) {}
    });
    b.addEventListener("keydown", function (ev) {
      var step = ev.key === "ArrowRight" ? 1 : (ev.key === "ArrowLeft" ? -1 : 0);
      var next = null;
      if (ev.key === "Home") next = tabs[0];
      else if (ev.key === "End") next = tabs[tabs.length - 1];
      else if (step) next = tabs[(i + step + tabs.length) % tabs.length];
      if (!next) return;
      ev.preventDefault();
      next.focus();
      next.click();
    });
  });

  /* счётчики вкладок берутся из data-n-* последней сводки */
  function syncCounts() {
    var rail = $("#rail .rail") || $("#rail");
    if (!rail) return;
    tabs.forEach(function (b) {
      var n = rail.getAttribute("data-n-" + b.getAttribute("data-tab"));
      var slot = b.querySelector(".tab-n");
      if (slot) slot.textContent = n === null || n === "" ? "" : n;
    });
    var pulse = $(".pulse");
    if (pulse) {
      var live = rail.getAttribute("data-live");
      pulse.classList.toggle("dim", live === "0");
    }
  }

  /* копирование: буфер обмена, при недоступном API — резервный путь */
  function fallbackCopy(text) {
    var ta = doc.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-2000px";
    doc.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = doc.execCommand("copy"); } catch (e) {}
    doc.body.removeChild(ta);
    return ok;
  }
  function copyText(value, btn) {
    var done = function (ok) {
      if (ok && btn) {
        var was = btn.textContent;
        btn.textContent = "скопировано";
        btn.classList.add("copied");
        setTimeout(function () {
          btn.classList.remove("copied");
          btn.textContent = was;
        }, 1600);
        say("Скопировано");
      } else if (!ok) {
        say("Буфер обмена недоступен — значение выделено, копируй вручную");
        var src = btn && btn.getAttribute("data-copy") ? $(btn.getAttribute("data-copy")) : null;
        if (src && src.select) src.select();
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      // writeText без жеста или без разрешения может зависнуть: ждём 700 мс и
      // уходим в резервный путь, чтобы кнопка всегда давала ответ
      var settled = false;
      var finish = function (ok) { if (!settled) { settled = true; done(ok); } };
      var timer = setTimeout(function () { finish(fallbackCopy(value)); }, 700);
      navigator.clipboard.writeText(value).then(
        function () { clearTimeout(timer); finish(true); },
        function () { clearTimeout(timer); finish(fallbackCopy(value)); }
      );
    } else {
      done(fallbackCopy(value));
    }
  }
  doc.body.addEventListener("click", function (ev) {
    var el = ev.target;
    var btn = el && el.closest ? el.closest("[data-copy]") : null;
    if (!btn) return;
    var sel = btn.getAttribute("data-copy");
    var node = sel ? $(sel) : null;
    var value = "";
    if (node) value = typeof node.value === "string" && node.value !== "" ? node.value : node.textContent;
    copyText((value || "").trim(), btn);
  });

  /* Подтверждение необратимых действий: диалог страницы вместо confirm().
     htmx 2 шлёт htmx:confirm перед каждым запросом; для hx-confirm в detail
     лежит question. preventDefault() отменяет запрос (и системный confirm),
     а продолжение — issueRequest(true) («подтверждение уже пройдено»). */
  var dlg = $("#confirm"), dlgBody = $("#dlg-body"), dlgOk = $("#dlg-ok"), dlgCancel = $("#dlg-cancel");
  var pendingAsk = null;
  doc.body.addEventListener("htmx:confirm", function (ev) {
    var detail = ev.detail;
    if (!detail || !detail.question || typeof detail.issueRequest !== "function") return;
    ev.preventDefault();
    if (!dlg || typeof dlg.showModal !== "function") {
      if (window.confirm(detail.question)) detail.issueRequest(true);
      return;
    }
    pendingAsk = detail;
    if (dlgBody) dlgBody.textContent = detail.question;
    dlg.showModal();
  });
  function finishDialog(ok) {
    var ask = pendingAsk;
    pendingAsk = null;
    if (dlg) dlg.close();
    if (ask && ok) ask.issueRequest(true);
  }
  if (dlgOk) dlgOk.addEventListener("click", function () { finishDialog(true); });
  if (dlgCancel) dlgCancel.addEventListener("click", function () { finishDialog(false); });
  if (dlg) {
    // закрыли без ответа (Escape, клик по фону) — запрос не уходит
    dlg.addEventListener("close", function () { pendingAsk = null; });
  }

  /* фильтр соединений: живёт вне опрашиваемого фрагмента, поэтому ввод не
     затирается очередной пересборкой таблицы */
  var cfilter = $("#cfilter"), ccounts = $("#ccounts");
  var cstate = { q: "", dir: "", fresh: false };
  function rowMatches(tr) {
    if (cstate.dir && tr.getAttribute("data-dir") !== cstate.dir) return false;
    if (cstate.fresh) {
      var age = parseInt(tr.getAttribute("data-age") || "99999", 10);
      if (age >= 10) return false;
    }
    if (cstate.q && (tr.textContent || "").toLowerCase().indexOf(cstate.q) === -1) return false;
    return true;
  }
  function applyFilter() {
    var rows = $all("#pane table tbody tr");
    if (!rows.length) {
      if (ccounts) ccounts.textContent = "";
      return;
    }
    var shown = 0;
    rows.forEach(function (tr) {
      var ok = rowMatches(tr);
      tr.classList.toggle("hidden", !ok);
      if (ok) shown += 1;
    });
    if (ccounts) ccounts.textContent = "показано " + shown + " из " + rows.length;
  }
  if (cfilter) {
    cfilter.addEventListener("input", function () {
      cstate.q = cfilter.value.trim().toLowerCase();
      applyFilter();
    });
  }
  var chips = $all("#ctools .chip-btn");
  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      cstate.dir = chip.getAttribute("data-dir") || "";
      cstate.fresh = chip.getAttribute("data-fresh") === "1";
      if (cstate.fresh) cstate.dir = "";
      chips.forEach(function (other) {
        other.setAttribute("aria-pressed", other === chip ? "true" : "false");
      });
      applyFilter();
    });
  });

  /* Модалка учётки: открывается, когда содержимое приехало именно в
     #sheet-body (ответ на «Настроить»/действие внутри диалога), и
     закрывается, когда тело опустело (например после удаления учётки).
     Реакция на любой своп недопустима: опросы сводки/вкладок заново
     открывали уже закрытый диалог (устаревшее тело в #sheet-body). */
  var sheet = $("#sheet"), sheetBody = $("#sheet-body");
  function syncSheet() {
    if (!sheet || !sheetBody) return;
    var has = sheetBody.children.length > 0;
    if (has && !sheet.open) sheet.showModal();
    else if (!has && sheet.open) sheet.close();
  }
  if (sheet) {
    // клик по затемнению вне карточки закрывает диалог
    sheet.addEventListener("click", function (ev) {
      if (ev.target === sheet) sheet.close();
    });
  }
  doc.body.addEventListener("click", function (ev) {
    var el = ev.target;
    var btn = el && el.closest ? el.closest("[data-close-modal]") : null;
    if (!btn) return;
    var box = btn.closest("dialog");
    if (box) box.close();
  });

  /* Автообновление не должно швырять прокрутку: до замены запоминаем позицию
     страницы и прокрутку контейнеров таблиц, после — возвращаем. Переключение
     вкладки (замена #pane) прокрутку не сохраняет: там другой контент. */
  var savedScroll = null;
  doc.body.addEventListener("htmx:beforeSwap", function (ev) {
    var target = ev.detail && ev.detail.target;
    if (target && target.id === "pane") {
      savedScroll = null;
      return;
    }
    savedScroll = {
      y: window.pageYOffset || window.scrollY || 0,
      boxes: $all(".scroll").map(function (el) { return el.scrollTop; })
    };
  });
  function restoreScroll() {
    if (!savedScroll) return;
    $all(".scroll").forEach(function (el, i) {
      var want = savedScroll.boxes[i];
      if (typeof want === "number" && el.scrollTop !== want) el.scrollTop = want;
    });
    var here = window.pageYOffset || window.scrollY || 0;
    if (Math.abs(here - savedScroll.y) > 2) window.scrollTo(0, savedScroll.y);
  }

  var connClock = new Intl.DateTimeFormat("ru-RU", {
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23"
  });
  var connDate = new Intl.DateTimeFormat("ru-RU", {
    year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit",
    minute: "2-digit", second: "2-digit", hourCycle: "h23", timeZoneName: "short"
  });
  function localizeConnTimes() {
    $all("table.conns time[datetime]").forEach(function (el) {
      var date = new Date(el.dateTime);
      if (!Number.isFinite(date.getTime())) return;
      el.textContent = connClock.format(date);
      el.title = connDate.format(date);
    });
  }

  /* после пересборки: локальное время, счётчики, фильтр, модалка, тост */
  doc.body.addEventListener("htmx:afterSwap", function (ev) {
    localizeConnTimes();
    syncCounts();
    applyFilter();
    restoreScroll();
    var tgt = ev && ev.detail && ev.detail.target;
    if (tgt && tgt.id === "sheet-body") syncSheet();
    var note = $("#rail [data-toast]");
    if (note) {
      say(note.getAttribute("data-toast"));
      note.parentNode.removeChild(note);
    }
  });

  doc.addEventListener("DOMContentLoaded", function () {
    localizeConnTimes();
    var start = (location.hash || "").replace(/^#/, "");
    if (!tabs.some(function (b) { return b.getAttribute("data-tab") === start; })) start = "channels";
    var btn = tabs.filter(function (b) { return b.getAttribute("data-tab") === start; })[0];
    if (btn) btn.click();
    applyFilter();
  });
})();"##;

/// Каркас страницы пульта: шапка, сводка состояния (свой опрос), вкладки со
/// счётчиками, панель фильтров соединений и одна область контента. Каждая
/// вкладка грузит свой фрагмент, который дальше опрашивает себя сам;
/// переключение вкладки страницу не перезагружает.
pub fn page(nonce: &str, ttl_secs: u64) -> String {
    let _ = ttl_secs;
    format!(
        r##"<!doctype html>
<html lang="ru"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="panel-nonce" content="{nonce}">
<title>vpn-chain — пульт входа</title>
<link rel="stylesheet" href="assets/panel.css">
<script src="assets/htmx.min.js"></script>
<script>try{{var t=localStorage.getItem("vpn-chain-theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t)}}catch(e){{}}</script>
</head><body>
<a class="skip" href="#pane">К содержимому</a>
<header class="top">
  <div class="brand"><span class="pulse" aria-hidden="true"></span><h1>vpn-chain</h1></div>
  <span class="top-role">русский вход · пульт наблюдения</span>
  <div class="top-right">
    <div class="seg theme-seg" role="group" aria-label="Тема оформления">
      <button type="button" class="seg-btn" data-theme-set="auto">Авто</button>
      <button type="button" class="seg-btn" data-theme-set="light">Светлая</button>
      <button type="button" class="seg-btn" data-theme-set="dark">Тёмная</button>
    </div>
  </div>
</header>
<div class="rail-host" id="rail" hx-get="frag/rail" hx-trigger="load, every 5s" hx-swap="innerHTML">
  <div class="rail"><span class="rail-load">сводка загружается…</span></div>
</div>
<nav class="tabs" role="tablist" aria-label="Разделы пульта">
  <button class="tab" role="tab" id="tab-channels" aria-controls="pane" aria-selected="false" data-tab="channels" hx-get="frag/channels" hx-target="#pane" hx-swap="innerHTML">Выходы<span class="tab-n"></span></button>
  <button class="tab" role="tab" id="tab-pins" aria-controls="pane" aria-selected="false" data-tab="pins" hx-get="frag/pins" hx-target="#pane" hx-swap="innerHTML">Пины<span class="tab-n"></span></button>
  <button class="tab" role="tab" id="tab-users" aria-controls="pane" aria-selected="false" data-tab="users" hx-get="frag/users" hx-target="#pane" hx-swap="innerHTML">Пользователи<span class="tab-n"></span></button>
  <button class="tab" role="tab" id="tab-conns" aria-controls="pane" aria-selected="false" data-tab="conns" hx-get="frag/conns" hx-target="#pane" hx-swap="innerHTML">Подключения<span class="tab-n"></span></button>
  <button class="tab" role="tab" id="tab-online" aria-controls="pane" aria-selected="false" data-tab="online" hx-get="frag/online" hx-target="#pane" hx-swap="innerHTML">Онлайн<span class="tab-n"></span></button>
</nav>
<main>
  <div class="ctools" id="ctools" hidden>
    <input class="input search" id="cfilter" type="search" autocomplete="off" spellcheck="false"
      placeholder="домен, адрес, выход, учётка" aria-label="Фильтр соединений">
    <div class="chips" role="group" aria-label="Быстрые признаки">
      <button type="button" class="chip-btn" aria-pressed="true">все</button>
      <button type="button" class="chip-btn" data-dir="route" aria-pressed="false">через выход</button>
      <button type="button" class="chip-btn" data-dir="direct" aria-pressed="false">напрямую</button>
      <button type="button" class="chip-btn" data-dir="dead" aria-pressed="false">отказы</button>
      <button type="button" class="chip-btn" data-fresh="1" aria-pressed="false">активные</button>
    </div>
    <span class="counts" id="ccounts"></span>
  </div>
  <div id="pane" class="card"></div>
</main>
<dialog class="dlg sheet" id="sheet" aria-labelledby="sheet-title">
  <div class="sheet-body" id="sheet-body"></div>
</dialog>
<dialog class="dlg" id="confirm" aria-labelledby="dlg-title">
  <h2 class="dlg-title" id="dlg-title">Подтверждение</h2>
  <p class="dlg-body" id="dlg-body"></p>
  <div class="dlg-actions">
    <button type="button" class="btn ghost" id="dlg-cancel">Отмена</button>
    <button type="button" class="btn primary" id="dlg-ok">Выполнить</button>
  </div>
</dialog>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<noscript><p class="muted">Для автообновления и вкладок нужен JS (htmx). Обновляйте страницу вручную.</p></noscript>
<script>{PAGE_JS}</script>
</body></html>"##,
        nonce = nonce,
        PAGE_JS = PAGE_JS
    )
}

/// Данные сводки состояния под шапкой.
#[derive(Debug, Clone, Default)]
pub struct RailCounts {
    /// выходов в состоянии
    pub exits_total: usize,
    /// выходов хотя бы с одним живым путём
    pub exits_alive: usize,
    /// путей (инбаунд-пар) всего
    pub paths_total: usize,
    /// путей живых по последним пробам
    pub paths_alive: usize,
    /// строк в буфере соединений
    pub conns: usize,
    /// онлайн-сессий (xray) или устройств из лога
    pub online: usize,
    pub pins: usize,
    pub users: usize,
    pub users_off: usize,
    /// ресурсы сервера из снимка (None — /proc недоступен, чипы не показывать)
    pub sys: Option<SysInfo>,
    /// сколько операций не применено к живому входу (None — применение не
    /// настроено)
    pub pending: Option<usize>,
    pub xray_reachable: bool,
    pub xray_uptime_secs: Option<u64>,
    pub snapshot_age_secs: Option<u64>,
    /// возраст снимка, после которого он устарел (из состояния)
    pub stale_after_secs: u64,
    /// итоги действий или объяснение недоступности данных
    pub notes: Vec<(String, bool)>,
    /// есть свежий снимок (для лампы в шапке)
    pub live: bool,
    /// снимок источников собран (без него счётчики только из состояния)
    pub snapshot_seen: bool,
}

/// Сводка состояния: счётчики + самое заметное на странице — неприменённые
/// изменения с кнопкой применения. Обновляется независимо от вкладки.
pub fn rail_view(rail: &RailCounts) -> String {
    let xray = if rail.xray_reachable {
        match rail.xray_uptime_secs {
            Some(secs) => format!(
                "<span class=\"pill ok\">xray · аптайм {}</span>",
                human_duration(secs)
            ),
            None => "<span class=\"pill ok\">xray активен</span>".to_string(),
        }
    } else {
        "<span class=\"pill dead\">xray недоступен</span>".to_string()
    };
    let snapshot = match rail.snapshot_age_secs {
        Some(age) if age > rail.stale_after_secs.max(1) => {
            format!("<span class=\"pill warn\">снимок {age} с назад</span>")
        }
        Some(age) => format!("<span class=\"pill ok\">снимок {age} с назад</span>"),
        None => "<span class=\"pill warn\">перебор молчит (fallback?)</span>".to_string(),
    };
    // подписи в именительном: «2/2 выхода живых» ломается на других числах
    let stats = [
        (
            "выходы живые",
            format!("{}/{}", rail.exits_alive, rail.exits_total),
            rail.exits_total > 0 && rail.exits_alive < rail.exits_total,
        ),
        (
            "пути живые",
            format!("{}/{}", rail.paths_alive, rail.paths_total),
            rail.paths_total > 0 && rail.paths_alive < rail.paths_total,
        ),
        ("соединения", rail.conns.to_string(), false),
        ("пины", rail.pins.to_string(), false),
        (
            "учётки",
            if rail.users_off > 0 {
                format!("{} ({} выкл)", rail.users, rail.users_off)
            } else {
                rail.users.to_string()
            },
            false,
        ),
    ];
    let mut out = String::from("<div class=\"rail\"");
    if rail.live {
        // счётчики для вкладок — только когда данные действительно есть
        out.push_str(&format!(
            " data-live=\"1\" data-n-channels=\"{}\" data-n-pins=\"{}\" \
             data-n-users=\"{}\" data-n-conns=\"{}\" data-n-online=\"{}\"",
            rail.exits_total, rail.pins, rail.users, rail.conns, rail.online,
        ));
    } else {
        out.push_str(" data-live=\"0\"");
    }
    out.push('>');
    if !rail.live {
        out.push_str(
            "<span class=\"rail-load\">данные не собраны — состояние и снимок не читаются</span>",
        );
        out.push_str("</div>");
        return out;
    }
    let lamps = if rail.snapshot_seen {
        let mut pills = format!("{xray}{snapshot}");
        pills.push_str(&sys_pills(rail.sys.as_ref()));
        format!("<div class=\"lamps\">{pills}</div>")
    } else {
        "<div class=\"lamps\"><span class=\"pill warn\">снимок источников не собран</span></div>"
            .to_string()
    };
    out.push_str(&lamps);
    out.push_str("<div class=\"stats\">");
    for (label, value, alert) in stats {
        let class = if alert { "stat alert" } else { "stat" };
        out.push_str(&format!(
            "<span class=\"{class}\"><b>{value}</b><span>{label}</span></span>"
        ));
    }
    out.push_str("</div>");
    match rail.pending {
        Some(count) if count > 0 => {
            out.push_str(&format!(
                "<div class=\"pending\"><span>⚠ {} не применено к живому входу</span>\
                 <form method=\"post\" action=\"action/users-apply\" hx-post=\"action/users-apply\" \
                 hx-target=\"#rail\" hx-swap=\"innerHTML\" \
                 hx-confirm=\"Применить конфиг? xray и AWG перезапустятся, активные сессии сбросятся (~2 с).\">\
                 <input type=\"hidden\" name=\"nonce\" value=\"{{nonce}}\">\
                 <input type=\"hidden\" name=\"from\" value=\"rail\">\
                 <button type=\"submit\" class=\"btn commit\">Применить к входу</button></form></div>",
                pending_words(count)
            ));
        }
        Some(_) => out.push_str("<span class=\"rail-note\">конфиг соответствует состоянию</span>"),
        None => out.push_str(
            "<span class=\"rail-note\">применение из панели не настроено (--config)</span>",
        ),
    }
    for (note, ok) in &rail.notes {
        let class = if *ok { "rail-note" } else { "rail-note bad" };
        let text = escape(note);
        out.push_str(&format!(
            "<span class=\"{class}\">{text}</span><span hidden data-toast=\"{text}\"></span>"
        ));
    }
    out.push_str("</div>");
    out
}

/// Фрагмент «Каналы»: по выходу — очередь путей, статусы, force, счётчики.
pub fn channels(snapshot: &PanelStatus, rows: Option<&ExitRow>) -> String {
    let mut out = String::new();
    // лампы xray и перебора показывает сводка в шапке — здесь они дублем не нужны
    out.push_str("<div class=\"card-title\"><h2>Каналы выхода</h2>");
    out.push_str(&format!(
        "<span class=\"meta\">выходы: {} · пути: {}</span>",
        snapshot.exits.len(),
        snapshot
            .exits
            .iter()
            .map(|exit| exit.channels.len())
            .sum::<usize>()
    ));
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
    out.push_str(&exit_queue(exit));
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

/// Очередь путей выхода: живой шаг подсвечен, выбранный обведён, мёртвый
/// зачёркнут. Это диаграмма перебора, а не список: оператору видно, каким шагом
/// выход держится и что за ним стоит.
fn exit_queue(exit: &ExitRow) -> String {
    if exit.channels.is_empty() {
        return String::new();
    }
    let mut out = String::from("<span class=\"queue\" aria-label=\"очередь путей\">");
    for channel in &exit.channels {
        let mut class = String::from("step");
        if channel.probed && channel.alive {
            class.push_str(" live");
        }
        if channel.selected {
            class.push_str(" sel");
        }
        if !channel.candidate || (channel.probed && !channel.alive) {
            class.push_str(" off");
        }
        out.push_str(&format!(
            "<span class=\"{class}\" title=\"{}\">{}</span>",
            escape(&channel.tag),
            channel.kind.suffix()
        ));
    }
    out.push_str("</span>");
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
pub fn conns(snapshot: &PanelStatus, rows: &[ConnRow], skipped: u64, probes: u64) -> String {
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
    if probes > 0 {
        out.push_str(&format!(
            "<p class=\"muted small\">проб выходов контроллера: {probes} — в списке они \
             скрыты, их статус во вкладке «Выходы»</p>"
        ));
    }
    if skipped > 0 {
        out.push_str(&format!(
            "<p class=\"muted small\">нераспознанных строк лога: {skipped}</p>"
        ));
    }
    if rows.is_empty() {
        out.push_str(
            "<div class=\"empty\"><h3>Записей нет</h3><p>Соединений не было или access-лог \
             только что ротирован. Новая строка появится здесь в течение секунды после \
             первого запроса клиента.</p></div>",
        );
        return pane("frag/conns", ttl_ms(snapshot) / 2, &out);
    }
    out.push_str("<div class=\"scroll\"><table class=\"conns\"><thead><tr><th>активность</th><th>источник</th><th>прото</th><th>назначение</th><th>куда</th><th>пользователь</th></tr></thead><tbody>");
    for row in rows {
        let age = human_age(snapshot.generated_at_ms, row.at_ms);
        // подсветка: строка жила меньше 10 с — видно, что список живой
        let age_secs = snapshot.generated_at_ms.saturating_sub(row.at_ms) / 1000;
        let fresh = if age_secs < 10 { " fresh" } else { "" };
        let utc = format_hms(row.at_ms, 0);
        let datetime = format!("{}.{:03}Z", utc.replacen(' ', "T", 1), row.at_ms % 1000);
        out.push_str(&format!(
            "<tr class=\"{row_class}{fresh}\" data-dir=\"{dir}\" data-age=\"{age_secs}\"><td class=\"when\"><b><time datetime=\"{datetime}\" title=\"{utc} UTC\">{clock} UTC</time></b><span class=\"muted small\"> {age}</span></td>\
             <td><code class=\"src\">{from}</code></td>\
             <td><span class=\"chip proto proto-{proto}\">{proto}</span></td>\
             <td><code class=\"dst\">{dst}</code></td>\
             <td>{direction}</td>\
             <td>{user}</td></tr>",
            row_class = if row.accepted { "ok-row" } else { "dead-row" },
            dir = direction_kind(snapshot, row),
            age_secs = age_secs,
            fresh = fresh,
            clock = format_clock(row.at_ms, 0),
            age = age,
            from = escape(&row.from),
            proto = row.proto(),
            dst = escape(&row.target_display()),
            direction = direction_label(snapshot, row),
            user = identity_label(&snapshot.users, row.email.as_deref()),
        ));
    }
    out.push_str("</tbody></table></div>");
    pane("frag/conns", ttl_ms(snapshot) / 2, &out)
}

/// Класс направления для фильтра списка (`data-dir`): напрямую / через выход /
/// отказ или блокировка / неизвестно.
fn direction_kind(snapshot: &PanelStatus, row: &ConnRow) -> &'static str {
    let Some(outbound) = row.outbound.as_deref() else {
        return if row.accepted { "unknown" } else { "dead" };
    };
    match outbound {
        "direct" | "dns" => "direct",
        "block" => "dead",
        "api" => "unknown",
        other => {
            let route = snapshot
                .exits
                .iter()
                .any(|exit| exit.channels.iter().any(|c| c.tag == other));
            if route {
                "route"
            } else {
                "unknown"
            }
        }
    }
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
        "<p class=\"hint\">Выход пина меняется прямо в его строке — это одна замена routing, \
         живьём через <code>xray api adrules</code>, без перезапуска xray.          <details><summary>форматы адресов</summary>Домен или суффикс: без префикса добавляется \
         <code>domain:</code> (домен и поддомены). Явные префиксы xray — <code>full:</code>, \
         <code>keyword:</code>, <code>regexp:</code> — сохраняются как есть.</details></p>",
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
        out.push_str(
            "<div class=\"empty\"><h3>Пинов нет</h3><p>Ни один домен не закреплён за \
             выходом: адрес уходит по спискам и selection-логике перебора. Закрепи адрес \
             формой выше — правило появится в routing живьём, без перезапуска xray.</p></div>",
        );
        return pane_static(&out);
    }
    out.push_str(
        "<div class=\"scroll\"><table class=\"pins\"><thead><tr><th>домен → выход</th>\
         <th>выход</th><th class=\"num\">действие</th></tr></thead><tbody>",
    );
    for pin in pins {
        out.push_str(&format!(
            "<tr><td class=\"pin-domain\"><code>{domain}</code><span class=\"wire\" aria-hidden=\"true\">\
             <i class=\"w-node\"></i><i class=\"w-line\"></i><i class=\"w-arrow\">▶</i></span></td>\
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
    /// Журнал неприменённых изменений (m11): человекочитаемые пункты,
    /// newest впереди; пуст — показывать только число/общий признак.
    pub journal: Vec<String>,
    /// Сколько операций над учётками не применено к живому входу. `None` —
    /// применение из панели не настроено (`panel serve` без `--config`).
    pub pending: Option<usize>,
    /// Можно ли нажать «применить» (есть `--config`).
    pub apply_enabled: bool,
    /// Настроен ли AWG-вход: без него состояние с пользователями невалидно.
    pub awg_ready: bool,
}

/// Вкладка «Пользователи»: таблица только для чтения + модалка учётки.
/// Строка таблицы намеренно не является формой: поля ввода и опасные кнопки в
/// ней заставляли гадать, что делает «подписка» и «параметры».
pub fn users_view(users: &[crate::state::User], panel: UsersPanel) -> String {
    let mut out = String::new();
    out.push_str(r##"<div class="card-title"><h2>Пользователи</h2>"##);
    out.push_str(&format!(
        r##"<span class="meta">{} · одна учётка = одно устройство на каждый вход</span>"##,
        users.len()
    ));
    out.push_str("</div>");
    out.push_str(&users_block(users, &panel));
    out.push_str(
        r##"<p class="muted small">Готовый конфиг AmneziaWG с ключом, сгенерированным на сервере, 
отдаётся кнопкой «Скачать конфиг AWG» в диалоге учётки (или CLI <code>vpn-chain awg client</code>) 
— это ротация identity. 
Кнопка «Настроить» открывает диалог учётки: там параметры, доступ, имя, подписка 
и удаление.</p>"##,
    );
    pane_static(&out)
}

/// Обновляемая часть вкладки: уведомления, добавление и таблица. Ответы на
/// действия из модалки приносят её заново через `hx-swap-oob`, чтобы таблица за
/// диалогом не оставалась устаревшей.
fn users_block(users: &[crate::state::User], panel: &UsersPanel) -> String {
    let mut out = String::from("<div class=\"users-block\" id=\"users-block\">");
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
            r##"<p class="notice warn">⚠ Параметры AWG-входа (entrance.awg) не заданы: состояние 
с пользователями без них невалидно, добавление недоступно.</p>"##,
        );
    }
    out.push_str(&users_pending(panel));
    let disabled = if panel.awg_ready { "" } else { " disabled" };
    out.push_str(&format!(
        r##"<div class="addrow">
<button type="button" class="btn primary" hx-get="frag/user-new" hx-target="#sheet-body" 
hx-swap="innerHTML"{disabled}>Добавить учётку</button>
<span class="muted small">Reality UUID и пару AWG-ключей генерирует сервер; приватный ключ 
клиента в состояние не попадает</span></div>"##,
    ));
    if users.is_empty() {
        out.push_str(
            r##"<div class="empty"><h3>Учётных записей нет</h3>
<p>Ни одно устройство не заведено на этот вход. Нажми «Добавить учётку» — identity
(Reality UUID и пара AWG-ключей) сгенерируются на сервере, приватный ключ клиента
в состояние не попадает.</p>
<code>vpn-chain user add &lt;имя&gt;</code></div>"##,
        );
        out.push_str("</div>");
        return out;
    }
    out.push_str(
        r##"<div class="scroll"><table class="users"><thead><tr><th class="num">id</th>
<th>имя</th><th>доступ</th><th>адрес AWG</th><th>Reality</th><th>подписка</th>
<th class="num">учётка</th></tr></thead><tbody>"##,
    );
    for user in users {
        out.push_str(&users_row(user));
    }
    out.push_str("</tbody></table></div></div>");
    out
}

/// Тот же блок для out-of-band замены: приходит в ответе на действие из модалки.
pub fn users_block_oob(users: &[crate::state::User], panel: &UsersPanel) -> String {
    let inner = users_block_body(users, panel);
    format!("<div class=\"users-block\" id=\"users-block\" hx-swap-oob=\"true\">{inner}</div>")
}

/// Содержимое блока без обёртки (для обычного и OOB ответа).
fn users_block_body(users: &[crate::state::User], panel: &UsersPanel) -> String {
    let full = users_block(users, panel);
    // обёртка та же — вырезаем только её внешние теги
    let open = full.find('>').unwrap() + 1;
    full[open..full.len() - "</div>".len()].to_string()
}

/// Строка таблицы: только показатели учётки и кнопка диалога.
fn users_row(user: &crate::state::User) -> String {
    let id = user.id;
    let name = escape(&user.name);
    let badge = if user.enabled {
        r##"<span class="badge ok">включена</span>"##
    } else {
        r##"<span class="badge dead">отключена</span>"##
    };
    let sub = match &user.sub_token {
        Some(_) => r##"<span class="badge ok">выдана</span>"##,
        None => r##"<span class="badge unknown">нет</span>"##,
    };
    format!(
        r##"<tr><td class="num">{id}</td>
<td><span class="user-name">{name}</span></td>
<td>{badge}</td>
<td><code>{addr}</code></td>
<td><code>user-{id}-reality</code><div class="tag"><code>{uuid}</code></div></td>
<td>{sub}</td>
<td class="actions"><button type="button" class="btn ghost" 
hx-get="frag/user-edit?user={id}" hx-target="#sheet-body" 
hx-swap="innerHTML">Настроить</button></td></tr>"##,
        addr = escape(&user.awg_address.to_string()),
        uuid = escape(&short_uuid(&user.reality_uuid)),
    )
}

/// Что показать в модалке учётки: параметры, доступ, имя, подписка, удаление.
#[derive(Debug, Clone, Copy)]
pub struct UserSheet<'a> {
    /// Учётка из состояния.
    pub user: &'a crate::state::User,
    /// Ссылка `vless://…` (None — вход настроен так, что ссылку не собрать).
    pub link: Option<&'a str>,
    /// Полный импортируемый конфиг AmneziaWG (None — серверная пара не
    /// выпускалась или вход не настроен).
    pub awg: Option<&'a str>,
    /// AWG-вход настроен (entrance.awg есть): без него выпуск конфига
    /// невозможен, и вместо кнопки выпуска показывается объяснение.
    pub awg_ready: bool,
    /// Публичный URL подписки (None — токен не выпускался).
    pub sub_url: Option<&'a str>,
    /// Текст подписки (только сразу после выпуска/ротации токена).
    pub sub_text: Option<&'a str>,
    /// Итог последнего действия в этом диалоге.
    pub note: Option<&'a str>,
    /// false — действие отклонено (текст в note — причина).
    pub note_ok: bool,
}

/// Диалог учётки (тело модалки). Каждое действие нацелено на `#sheet-body` и
/// несёт `from=modal`, поэтому ответом приходит этот же диалог со свежими
/// значениями плюс обновлённая таблица.
pub fn user_modal(sheet: &UserSheet) -> String {
    let user = sheet.user;
    let id = user.id;
    let name = escape(&user.name);
    let mut out = String::from("<div class=\"sheet-head\"><div><h3 id=\"sheet-title\">");
    out.push_str(&name);
    out.push_str("</h3><span class=\"tag\">id ");
    out.push_str(&id.to_string());
    out.push_str(" · адрес ");
    out.push_str(&escape(&user.awg_address.to_string()));
    out.push_str("</span></div>");
    let badge = if user.enabled {
        r##"<span class="badge ok">доступ включён</span>"##
    } else {
        r##"<span class="badge dead">доступ отключён</span>"##
    };
    out.push_str(badge);
    out.push_str(
        r##"<button type="button" class="btn ghost" data-close-modal>Закрыть</button></div>"##,
    );
    if let Some(note) = sheet.note {
        let class = if sheet.note_ok {
            "notice ok"
        } else {
            "notice warn"
        };
        let mark = if sheet.note_ok { "✓" } else { "⚠" };
        out.push_str(&format!(
            r##"<p class="{class}">{mark} {}</p>"##,
            escape(note)
        ));
    }

    // параметры подключения — копируемыми блоками
    out.push_str("<section class=\"sheet-sec\"><h4>Параметры подключения</h4>");
    match sheet.link {
        Some(link) => {
            out.push_str(
                r##"<span class="plabel">Ссылка VLESS + Reality — вставить в клиент как ссылку</span>"##,
            );
            out.push_str(&textarea(link, 3, "ссылка vless", &format!("u-{id}-vless")));
        }
        None => out.push_str(
            r##"<p class="muted small">Ссылку не собрать: проверь ключи Reality-входа в состоянии.</p>"##,
        ),
    }
    match sheet.awg {
        Some(awg) => {
            out.push_str(
                r##"<span class="plabel">Конфиг AmneziaWG 3.1 — вставьте в приложение целиком 
или скачайте файлом</span>"##,
            );
            out.push_str(&textarea(awg, 12, "конфиг AWG", &format!("u-{id}-awg")));
            out.push_str(&format!(
                r##"<div class="copywrap">
<a class="btn primary" href="awg-conf?user={id}&amp;nonce={{nonce}}">Скачать конфиг AWG (.conf)</a></div>
<span class="muted small">Тот же текст, что в поле: приватный ключ хранится в состоянии 
входа (0600), наружу уходит только сюда и в файл. Меняется только при выпуске новой пары 
или CLI <code>awg client</code>.</span>"##,
            ));
        }
        None if sheet.awg_ready => out.push_str(&format!(
            r##"<p class="muted small">Готового конфига нет: ключи этой учётки генерировались 
на стороне клиента (или учётка заведена до m11). Выпуск создаст новую пару на сервере — 
прежний ручной/старый конфиг AmneziaWG перестанет работать (Reality UUID и подписка не 
меняются), пир попадёт в живой вход после «Применить к входу».</p>
<form class="inline" method="post" action="action/user-awg-issue" 
hx-post="action/user-awg-issue" hx-target="#sheet-body" hx-swap="innerHTML" 
hx-confirm="Выпустить новую пару ключей AWG? Прежний конфиг учётки перестанет работать.">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<button type="submit" class="btn primary">Выпустить конфиг AWG</button></form>"##,
        )),
        None => out.push_str(
            r##"<p class="muted small">Параметры AWG-входа не заданы: entrance.awg не задан или 
ключи не сходятся.</p>"##,
        ),
    }
    out.push_str(&format!(
        r##"<span class="plabel">Reality UUID клиента</span><div class="copywrap">
<code id="u-{id}-uuid" class="mono-block">{uuid}</code>
<button type="button" class="btn ghost" data-copy="#u-{id}-uuid">Скопировать</button></div>"##,
        uuid = escape(&user.reality_uuid)
    ));
    out.push_str("</section>");

    // доступ
    let (toggle, toggle_label, hint) = if user.enabled {
        (
            "action/user-disable",
            "Отключить доступ",
            "учётка уйдёт из живого конфига; Reality UUID и AWG-ключ сохранятся — 
включение вернёт те же identity",
        )
    } else {
        (
            "action/user-enable",
            "Включить доступ",
            "учётка вернётся в живой конфиг с теми же ключами",
        )
    };
    out.push_str(&format!(
        r##"<section class="sheet-sec"><h4>Доступ</h4>
<form class="inline" method="post" action="{toggle}" hx-post="{toggle}" 
hx-target="#sheet-body" hx-swap="innerHTML">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<button type="submit" class="btn">{toggle_label}</button></form>
<span class="muted small">{hint}. Пока не нажато «Применить к входу», живой вход работает 
как раньше.</span></section>"##,
    ));

    // имя
    out.push_str(&format!(
        r##"<section class="sheet-sec"><h4>Имя учётки</h4>
<form class="pin-form" method="post" action="action/user-rename" hx-post="action/user-rename" 
hx-target="#sheet-body" hx-swap="innerHTML">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<input type="text" name="name" value="{name}" maxlength="64" required autocomplete="off" 
spellcheck="false" aria-label="имя учётки">
<button type="submit" class="btn">Сохранить имя</button></form>
<span class="muted small">Переименование identity не меняет.</span></section>"##,
    ));

    // подписка
    out.push_str("<section class=\"sheet-sec\"><h4>Ссылка-подписка</h4>");
    match sheet.sub_url {
        Some(url) => {
            out.push_str(
                r##"<span class="plabel">URL подписки — клиент забирает по нему конфиг; отзыв — «Обновить токен»</span>"##,
            );
            out.push_str(&textarea(url, 1, "URL подписки", &format!("u-{id}-sub")));
            if let Some(text) = sheet.sub_text {
                out.push_str(
                    r##"<span class="plabel">Текст подписки — то же самое отдаёт GET /sub/&lt;токен&gt;</span>"##,
                );
                out.push_str(&textarea(
                    text,
                    10,
                    "текст подписки",
                    &format!("u-{id}-subtext"),
                ));
            }
            out.push_str(&format!(
                r##"<form class="inline" method="post" action="action/user-token-reset" 
hx-post="action/user-token-reset" hx-target="#sheet-body" hx-swap="innerHTML" 
hx-confirm="Обновить токен? Старый URL подписки перестанет работать.">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<button type="submit" class="btn danger">Обновить токен</button></form>
<span class="muted small">Старый URL перестанет отдавать конфиг сразу, новый ключ не 
меняется.</span>"##,
            ));
        }
        None => out.push_str(&format!(
            r##"<p class="muted small">Подписка ещё не выпускалась: токен — это секретная часть URL, 
отзывается «Обновить токен».</p>
<form class="inline" method="post" action="action/user-sub" hx-post="action/user-sub" 
hx-target="#sheet-body" hx-swap="innerHTML">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<button type="submit" class="btn primary">Выдать ссылку-подписку</button></form>"##,
        )),
    }
    out.push_str("</section>");

    // удаление
    out.push_str(&format!(
        r##"<section class="sheet-sec danger"><h4>Удаление</h4>
<form class="inline" method="post" action="action/user-remove" hx-post="action/user-remove" 
hx-target="#sheet-body" hx-swap="innerHTML" 
hx-confirm="Удалить учётку {name}? Ссылка-подписка и AWG-пир будут отозваны.">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="user" value="{id}">
<input type="hidden" name="from" value="modal">
<button type="submit" class="btn danger">Удалить учётку</button></form>
<span class="muted small">Identity не восстановить: для нового устройства придётся 
заводить учётку заново.</span></section>"##,
    ));
    out
}

/// Тело модалки «новая учётка».
pub fn user_new_sheet(awg_ready: bool) -> String {
    let disabled = if awg_ready { "" } else { " disabled" };
    let mut out = String::from(
        r##"<div class="sheet-head"><div><h3 id="sheet-title">Новая учётка</h3>
<span class="tag">identity сгенерирует сервер</span></div>
<button type="button" class="btn ghost" data-close-modal>Закрыть</button></div>"##,
    );
    if !awg_ready {
        out.push_str(
            r##"<p class="notice warn">⚠ Параметры AWG-входа (entrance.awg) не заданы: без них 
состояние с пользователями невалидно.</p>"##,
        );
    }
    out.push_str(&format!(
        r##"<form class="pin-form" method="post" action="action/user-add" 
hx-post="action/user-add" hx-target="#sheet-body" hx-swap="innerHTML">
<input type="hidden" name="nonce" value="{{nonce}}">
<input type="hidden" name="from" value="modal">
<input type="text" name="name" placeholder="имя учётки (устройство)" required maxlength="64" 
autocomplete="off" spellcheck="false" aria-label="имя пользователя">
<input type="text" name="public_key" placeholder="опционально: публичный ключ клиента AmneziaWG" 
maxlength="64" autocomplete="off" spellcheck="false" aria-label="публичный ключ AWG">
<button type="submit" class="btn primary"{disabled}>Создать учётку</button></form>
<p class="muted small">Публичный ключ можно не указывать — тогда пара ключей генерируется на 
сервере, а готовый конфиг скачивается в диалоге учётки (или CLI <code>vpn-chain awg client 
&lt;имя&gt;</code>). Учётка появится в списке и в сводке; к живому входу — кнопка «Применить к входу».</p>"##,
    ));
    out
}

/// Баннер неприменённых изменений + кнопка применения (или объяснение, почему
/// кнопки нет).
fn users_pending(panel: &UsersPanel) -> String {
    match panel.pending {
        Some(count) if count > 0 => {
            let list = pending_journal_list(panel);
            let mut out = String::new();
            if panel.apply_enabled {
                out.push_str(&format!(
                    r##"<form class="pin-form" method="post" action="action/users-apply" 
hx-post="action/users-apply" hx-target="#pane" hx-swap="innerHTML" 
hx-confirm="Применить конфиг? Активные сессии будут сброшены (~2 с).">
<input type="hidden" name="nonce" value="{{nonce}}">
<button type="submit" class="btn commit">Применить к входу</button>
<span class="muted small">⚠ не применено к живому входу: {} · рендер → 
<code>xray run -test</code> → замена файла → рестарт юнита → <code>awg apply</code>. 
Активные сессии сбросятся (~2 с).</span></form>{list}"##,
                    pending_words(count)
                ));
            } else {
                out.push_str(&format!(
                    r##"<p class="notice warn">⚠ не применено к живому входу: {}</p>{list}"##,
                    pending_words(count)
                ));
            }
            out
        }
        Some(_) => r##"<p class="muted small">Конфиг соответствует состоянию.</p>"##.to_string(),
        None => {
            let list = pending_journal_list(panel);
            format!(
                r##"<p class="muted small">Применение из панели не настроено (<code>panel serve</code> 
без <code>--config</code>): меняется только состояние, конфиг применяй CLI.</p>{list}"##
            )
        }
    }
}

/// Список неприменённых операций под баннером (m11). Пустой журнал — пусто:
/// например после рестарта панели при divergent конфиге остаётся только
/// общий признак.
fn pending_journal_list(panel: &UsersPanel) -> String {
    if panel.journal.is_empty() {
        return String::new();
    }
    let items = panel
        .journal
        .iter()
        .map(|entry| format!("<li>{}</li>", escape(entry)))
        .collect::<Vec<_>>()
        .join("");
    format!("<ul class=\"pending-list\">{items}</ul>")
}

/// «2 изменения», «5 изменений» — чтобы не писать «2 изменения изменения».
/// Килобайты — человекочитаемо (МБ/ГБ в двоичной системе).
fn human_kb(kb: u64) -> String {
    const MB: u64 = 1024;
    const GB: u64 = 1024 * 1024;
    if kb >= GB {
        let whole = kb / GB;
        let frac = (kb % GB) * 10 / GB;
        format!("{whole}.{frac} ГБ")
    } else if kb >= MB {
        format!("{} МБ", (kb + MB / 2) / MB)
    } else {
        format!("{kb} КБ")
    }
}

/// Чипы ресурсов сервера (m11): RAM, swap (если есть) и нагрузка CPU —
/// loadavg за минуту на ядро, полные значения в title. Нет данных — пусто.
pub(crate) fn sys_pills(sys: Option<&SysInfo>) -> String {
    let Some(sys) = sys else {
        return String::new();
    };
    let mem_class = if sys.mem_critical() {
        "pill warn"
    } else {
        "pill"
    };
    let mut out = format!(
        "<span class=\"{mem_class}\" title=\"использовано {} из {}, свободно {}\">RAM {}/{}</span>",
        human_kb(sys.mem_used_kb()),
        human_kb(sys.mem_total_kb),
        human_kb(sys.mem_avail_kb),
        human_kb(sys.mem_used_kb()),
        human_kb(sys.mem_total_kb),
    );
    if sys.swap_total_kb > 0 {
        let class = if sys.swap_critical() {
            "pill warn"
        } else {
            "pill"
        };
        out.push_str(&format!(
            "<span class=\"{class}\" title=\"swap: использовано {} из {}\">swap {}/{}</span>",
            human_kb(sys.swap_used_kb()),
            human_kb(sys.swap_total_kb),
            human_kb(sys.swap_used_kb()),
            human_kb(sys.swap_total_kb),
        ));
    }
    let load = sys.load_per_core();
    let class = if sys.load_critical() {
        "pill warn"
    } else {
        "pill"
    };
    out.push_str(&format!(
        "<span class=\"{class}\" title=\"loadavg {}/{}/{} · ядер {}\">CPU {:.2}</span>",
        sys.load_milli[0] as f64 / 1000.0,
        sys.load_milli[1] as f64 / 1000.0,
        sys.load_milli[2] as f64 / 1000.0,
        sys.cores,
        load,
    ));
    out
}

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

/// UUID без хвоста: в таблице достаточно начала, полный — в параметрах.
fn short_uuid(uuid: &str) -> String {
    let head: String = uuid.chars().take(8).collect();
    if uuid.chars().count() > 8 {
        format!("{head}…")
    } else {
        head
    }
}

/// Readonly-поле для копирования: выделяется кликом, кнопка «Скопировать»
/// берёт значение прямо со страницы (без запроса к серверу).
fn textarea(value: &str, rows: u32, label: &str, id: &str) -> String {
    format!(
        r##"<div class="copywrap">
<textarea class="copy" id="{id}" rows="{rows}" readonly spellcheck="false" 
aria-label="{label}">{value}</textarea>
<button type="button" class="btn ghost" data-copy="#{id}">Скопировать</button></div>"##,
        value = escape(value),
        id = escape(id),
        rows = rows,
        label = escape(label),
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
                identity_label(&snapshot.users, Some(&user.label)),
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
                    entry.1 += 1;
                    entry.2 = entry.2.max(row.at_ms);
                    if !user.is_empty() && !entry.3.contains(&user) {
                        entry.3.push(user);
                    }
                }
                None => devices.push((
                    host,
                    1,
                    row.at_ms,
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
                    .map(|u| identity_label(&snapshot.users, Some(u)))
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
        // одинаковые ошибки API повторяются на каждый вызов — показываем по разу
        let mut seen: Vec<&str> = Vec::new();
        for error in &snapshot.api_errors {
            if !seen.contains(&error.as_str()) {
                seen.push(error);
            }
        }
        out.push_str("<p class=\"muted small\">служебные ошибки: ");
        for error in seen.iter().take(3) {
            out.push_str(&format!("{} · ", escape(error)));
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
/// Пользователь строки лога: если email — ярлык известной учётки
/// (`user-<id>-…`), показываем её имя (его выбирает оператор, это не секрет);
/// неизвестный email по-прежнему усечён (см. «Маскирование чувствительных
/// значений»).
fn identity_label(users: &[crate::panel::status::UserLabel], value: Option<&str>) -> String {
    let Some(value) = value else {
        return "<span class=\"muted\">—</span>".to_string();
    };
    let stem = value.split('@').next().unwrap_or(value);
    if let Some(rest) = stem.strip_prefix("user-") {
        if let Some((head, _)) = rest.split_once('-') {
            if let Ok(id) = head.parse::<u64>() {
                if let Some(user) = users.iter().find(|label| label.id == id) {
                    return format!(
                        "<span class=\"who\"><b>{}</b><span class=\"tag\">id {}</span></span>",
                        escape(&user.name),
                        id
                    );
                }
            }
        }
    }
    short_identity(Some(stem))
}

/// Неизвестная личность: только первые 6 и последние 4 символа (spec).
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
        let html = conns(&status, &rows, 0, 0);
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
        let html = conns(&status, &rows, 3, 0);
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
        // признаки направления и возраста — по ним работает фильтр вкладки
        assert!(html.contains("data-dir=\"direct\""), "{html}");
        assert!(html.contains("data-dir=\"route\"") || html.contains("data-dir=\"dead\""));
        assert!(html.contains("data-age=\""), "нет возраста строки");
        assert!(html.contains("user-1…lity"), "{html}");
        // счётчик нераспознанных строк и путь источника
        assert!(html.contains("нераспознанных строк лога: 3"));
        assert!(html.contains("/tmp/vpn-chain-panel-test.log"));
    }

    #[test]
    fn unknown_outbound_is_not_hidden() {
        let mut status = status_for("unknown", Some("se-xhttp"), true);
        status.exits[0].channels.clear();
        let rows = rows_from_fixture("unknown");
        let html = conns(&status, &rows, 0, 0);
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
            at_ms: at,
            from: format!("192.0.2.5:{port}"),
            target: format!("tcp:h{port}.test:443"),
            inbound: Some("reality-in".to_string()),
            outbound: Some("se-reality".to_string()),
            accepted: true,
            email: None,
        };
        let rows = vec![row(1, base + 4_000), row(2, base - 60_000)];
        let html = conns(&status, &rows, 0, 0);
        assert!(
            html.contains("class=\"ok-row fresh\""),
            "свежая строка не подсвечена"
        );
        assert!(html.contains(" 1 с<"), "нет возраста свежей строки: {html}");
        assert!(html.contains(" 1 м<"), "нет возраста старой строки: {html}");
        // старая строка — без подсветки
        assert_eq!(html.matches("ok-row fresh").count(), 1);
        assert!(!html.contains(">×</th>"), "лишний столбец повторов");
    }

    #[test]
    fn conns_time_has_absolute_timestamp_and_utc_fallback() {
        let mut status = status_for("conn-time", Some("se-xhttp"), true);
        status.local_offset_secs = 3 * 3600;
        let rows = rows_from_fixture("conn-time");
        let html = conns(&status, &rows, 0, 0);
        assert!(
            html.contains("<time datetime=\"2026-12-29T14:00:06.000Z\" title=\"2026-12-29 14:00:06 UTC\">14:00:06 UTC</time>"),
            "{html}"
        );
    }

    /// Онлайн-блок группирует соединения по устройству (IP без порта).
    #[test]
    fn online_groups_rows_by_device() {
        let mut status = status_for("group", Some("se-xhttp"), true);
        status.online.clear();
        let mk = |port: u64, target: &str, at: u64| crate::panel::accesslog::ConnRow {
            at_ms: at,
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
        let co = conns(&status, &rows, 0, 0);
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

    /// Тема — трёхпозиционный сегмент (Авто/Светлая/Тёмная): авто = системная
    /// (color-scheme light dark + light-dark()), выбор хранится в
    /// localStorage. Медиа-запроса prefers-color-scheme в CSS нет.
    #[test]
    fn page_has_theme_control() {
        let html = page("nonce123", 2);
        assert!(html.contains("theme-seg"), "нет переключателя темы: {html}");
        for mode in ["auto", "light", "dark"] {
            assert!(
                html.contains(&format!("data-theme-set=\"{mode}\"")),
                "нет режима {mode}: {html}"
            );
        }
        assert!(html.contains("vpn-chain-theme"));
        // ранний скрипт в <head> ставит тему до отрисовки (без мигания)
        let head_end = html.find("</head>").unwrap();
        let head = &html[..head_end];
        assert!(
            head.contains("localStorage.getItem(\"vpn-chain-theme\")"),
            "тема должна ставиться в <head>: {head}"
        );
        assert!(PANEL_CSS.contains("light-dark("));
        assert!(PANEL_CSS.contains(":root[data-theme=\"light\"]"));
        assert!(PANEL_CSS.contains(":root[data-theme=\"dark\"]"));
        assert!(!PANEL_CSS.contains("@media (prefers-color-scheme"));
    }

    /// Каркас пульта: сводка со своим опросом, диалог подтверждения, панель
    /// фильтров соединений, роли табов, тост, доступность.
    #[test]
    fn page_has_rail_dialog_filters_and_tab_roles() {
        let html = page("n", 2);
        assert!(
            html.contains("hx-get=\"frag/rail\""),
            "сводка не опрашивается"
        );
        assert!(html.contains("id=\"rail\""));
        assert!(html.contains("id=\"confirm\""), "нет диалога подтверждения");
        assert!(html.contains("id=\"cfilter\""), "нет фильтра соединений");
        assert!(
            html.contains("id=\"ctools\" hidden"),
            "фильтр скрыт до вкладки"
        );
        assert!(html.contains("role=\"tablist\""));
        assert_eq!(html.matches("aria-controls=\"pane\"").count(), 5, "{html}");
        assert!(html.contains("role=\"status\""), "нет живого тоста");
        // необратимые действия подтверждает диалог страницы, а не confirm()
        assert!(PAGE_JS.contains("htmx:confirm"), "диалог не перехватывает");
        // модалка реагирует только на своп своего тела: опросы её не открывают
        assert!(
            PAGE_JS.contains("tgt.id === \"sheet-body\"") && PAGE_JS.contains("if (tgt"),
            "syncSheet не привязан к цели свопа"
        );
        assert!(PANEL_CSS.contains("prefers-reduced-motion"));
        assert!(PANEL_CSS.contains(":focus-visible"));
        assert!(PANEL_CSS.contains("class=\"skip\"") || PANEL_CSS.contains(".skip"));
    }

    /// Сводка: счётчики для вкладок, самое заметное — неприменённое, и носитель
    /// страницы в форме применения.
    #[test]
    fn rail_shows_counts_and_pending_cta() {
        let base = RailCounts {
            sys: Some(crate::panel::status::SysInfo {
                mem_total_kb: 366_000,
                mem_avail_kb: 120_000,
                swap_total_kb: 1_048_576,
                swap_free_kb: 524_288,
                load_milli: [850, 700, 650],
                cores: 2,
            }),
            exits_total: 2,
            exits_alive: 1,
            paths_total: 4,
            paths_alive: 3,
            conns: 14,
            online: 1,
            pins: 33,
            users: 3,
            users_off: 1,
            pending: Some(2),
            xray_reachable: true,
            xray_uptime_secs: Some(7200),
            snapshot_age_secs: Some(3),
            stale_after_secs: 30,
            notes: Vec::new(),
            live: true,
            snapshot_seen: true,
        };
        let html = rail_view(&base);
        assert!(html.contains("data-n-pins=\"33\""), "{html}");
        assert!(html.contains("data-n-conns=\"14\""));
        assert!(html.contains("data-n-online=\"1\""));
        assert!(html.contains("1/2"), "нет живых выходов: {html}");
        assert!(html.contains("2 изменения не применено"), "{html}");
        assert!(html.contains("Применить к входу"));
        assert!(html.contains("action=\"action/users-apply\""));
        assert!(html.contains("hx-confirm="), "применение без подтверждения");
        assert!(html.contains("value=\"{nonce}\""), "потерян носитель");
        assert!(html.contains("data-live=\"1\""));
        assert!(html.contains("аптайм"), "{html}");

        // применение не настроено — кнопки нет, объяснение есть
        let none = RailCounts {
            pending: None,
            ..base
        };
        let html = rail_view(&none);
        assert!(!html.contains("Применить к входу"), "{html}");
        assert!(html.contains("не настроено"));

        // всё применено — CTA гаснет
        let ok = RailCounts {
            pending: Some(0),
            ..none.clone()
        };
        assert!(rail_view(&ok).contains("конфиг соответствует состоянию"));

        // итог действия из сводки уезжает в тост
        let noted = RailCounts {
            notes: vec![("конфиг применён".to_string(), true)],
            ..ok.clone()
        };
        let noted = rail_view(&noted);
        assert!(noted.contains("data-toast=\"конфиг применён\""), "{noted}");
    }

    /// Без данных сводка не врёт: чисел нет, есть объяснение, CTA нет.
    #[test]
    fn rail_without_data_explains_itself() {
        let dead = RailCounts {
            live: false,
            ..Default::default()
        };
        let html = rail_view(&dead);
        assert!(html.contains("данные не собраны"), "{html}");
        assert!(html.contains("data-live=\"0\""));
        assert!(!html.contains("Применить к входу"));
        assert!(
            !html.contains("data-n-pins=\"0\""),
            "нули вместо данных: {html}"
        );

        // состояние читается, снимка нет — счётчики есть, лампы предупреждают
        let partial = RailCounts {
            live: true,
            snapshot_seen: false,
            users: 2,
            pins: 5,
            pending: Some(1),
            ..Default::default()
        };
        let html = rail_view(&partial);
        assert!(html.contains("data-n-users=\"2\""), "{html}");
        assert!(html.contains("снимок источников не собран"));
        assert!(html.contains("Применить к входу"));
    }

    /// Диалог учётки: копируемые параметры, понятные названия действий,
    /// подтверждение необратимого и `from=modal` на всех формах.
    #[test]
    fn user_modal_shows_params_and_named_actions() {
        use crate::state::User;
        let user = User {
            id: 7,
            name: "телефон".to_string(),
            enabled: true,
            reality_uuid: "aaaa1111-2222-3333-4444-555566667777".to_string(),
            awg_public_key: "key=".to_string(),
            awg_address: "10.9.0.9".parse().unwrap(),
            sub_token: Some("t".repeat(32)),
            awg_client_private_key: None,
        };
        let html = user_modal(&UserSheet {
            user: &user,
            link: Some("vless://aaaa@example.com:443"),
            awg: Some("[Interface]\nPrivateKey = xxx\n[Peer]"),
            awg_ready: true,
            sub_url: Some("https://example/sub/t"),
            sub_text: None,
            note: Some("токен выпущен впервые: abc123…"),
            note_ok: true,
        });
        // копируемые блоки
        assert!(html.contains("data-copy=\"#u-7-vless\""), "{html}");
        assert!(html.contains("data-copy=\"#u-7-sub\""));
        assert!(html.contains("id=\"u-7-awg\""));
        // скачивание готового conf файлом — прямо из диалога
        assert!(html.contains("Скачать конфиг AWG"), "{html}");
        assert!(
            html.contains("href=\"awg-conf?user=7&amp;nonce={nonce}\""),
            "{html}"
        );
        assert!(
            html.contains("data-copy=\"#u-7-uuuid\"") || html.contains("data-copy=\"#u-7-uuid\"")
        );
        assert!(html.contains("Скопировать"));
        // действия названы так, чтобы было понятно, что произойдёт
        for label in [
            "Отключить доступ",
            "Сохранить имя",
            "Обновить токен",
            "Удалить учётку",
        ] {
            assert!(html.contains(label), "нет названия «{label}»: {html}");
        }
        // всё остаётся внутри диалога и несёт from=modal
        assert!(html.matches("#sheet-body").count() >= 4, "{html}");
        assert_eq!(html.matches("value=\"modal\"").count(), 4, "{html}");
        assert!(
            html.contains("hx-confirm="),
            "необратимое без подтверждения"
        );
        assert!(html.contains("value=\"{nonce}\""), "потерян носитель");
        assert!(
            html.contains("токен выпущен впервые"),
            "итог действия не показан"
        );
        // импортируемый конфиг показан целиком (приватник — осознанно, m11)
        assert!(html.contains("PrivateKey = xxx"), "{html}");
        assert!(html.contains("Скачать конфиг AWG"), "{html}");
        assert!(!html.contains("secretkey"));
    }

    /// Диалог новой учётки: форма добавления с генерацией на сервере.
    #[test]
    fn user_new_sheet_offers_add_form() {
        let html = user_new_sheet(true);
        assert!(html.contains("Новая учётка"), "{html}");
        assert!(html.contains("action=\"action/user-add\""));
        assert!(html.contains("value=\"modal\""));
        assert!(html.contains("value=\"{nonce}\""));
        assert!(html.contains("data-close-modal"));
        // без AWG-входа — предупреждение
        assert!(user_new_sheet(false).contains("entrance.awg"));
    }

    /// Строка таблицы «Пользователи» — только показатели и вход в диалог.
    #[test]
    fn users_table_is_read_only() {
        use crate::state::User;
        let users = vec![User {
            id: 1,
            name: "ноут".to_string(),
            enabled: true,
            reality_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            awg_public_key: "k=".to_string(),
            awg_address: "10.9.0.2".parse().unwrap(),
            sub_token: None,
            awg_client_private_key: None,
        }];
        let html = users_view(
            &users,
            UsersPanel {
                notice: None,
                pending: Some(0),
                journal: Vec::new(),
                apply_enabled: true,
                awg_ready: true,
            },
        );
        let body = &html[html.find("<tbody>").unwrap()..html.find("</tbody>").unwrap()];
        assert!(body.contains("Настроить"), "нет входа в диалог: {body}");
        assert!(
            !body.contains("<input"),
            "в строке таблицы появилось поле ввода: {body}"
        );
        assert!(
            !body.contains("hx-post"),
            "в строке таблицы осталась форма: {body}"
        );
        assert!(
            html.contains("frag/user-new"),
            "нет кнопки добавления: {html}"
        );
        // блок таблицы помечен для OOB-обновления из модалки
        assert!(html.contains("id=\"users-block\""), "{html}");
    }

    /// Пробный трафик контроллера скрыт из ленты, но назван числом.
    #[test]
    fn conns_reports_hidden_probes() {
        let status = status_for("probes", Some("se-xhttp"), true);
        let rows = rows_from_fixture("probes");
        let html = conns(&status, &rows, 0, 7);
        assert!(html.contains("проб выходов контроллера: 7"), "{html}");
        assert!(html.contains("вкладке «Выходы»"), "{html}");
        // без проб подпись не нужна
        assert!(!conns(&status, &rows, 0, 0).contains("проб выходов"));
    }

    /// Известная учётка подписывается именем, неизвестная — усечённым ярлыком.
    #[test]
    fn connections_label_known_accounts_by_name() {
        use crate::panel::status::UserLabel;
        let users = vec![UserLabel {
            id: 2,
            name: "телефон".to_string(),
        }];
        let known = identity_label(&users, Some("user-2-reality"));
        assert!(known.contains("телефон"), "{known}");
        assert!(known.contains("id 2"), "{known}");
        let unknown = identity_label(&users, Some("deadbeefcafe1234567890"));
        assert!(unknown.contains("…"), "не усечено: {unknown}");
        assert!(!unknown.contains("deadbeefcafe1234567890"));
        assert_eq!(
            identity_label(&users, None),
            "<span class=\"muted\">—</span>"
        );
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
        // диаграмма маршрута адрес → выход
        assert!(
            html.contains("class=\"wire\""),
            "нет диаграммы маршрута: {html}"
        );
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
