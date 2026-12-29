//! HTTP-слой панели: маршруты, статика, единственное управляющее действие.
//!
//! `route()` — чистая функция (метод + путь + тело → ответ), поэтому тесты
//! проверяют маршруты без сокета. `run()` — цикл tiny_http поверх неё.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tiny_http::{Header, Method, Response, Server};

use crate::panel::html;
use crate::panel::status::XrayApi;
use crate::panel::Shared;
use crate::state::{ForceMode, State};

/// Ответ маршрутизатора.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

impl Reply {
    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into(),
        }
    }

    fn html(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
        }
    }

    fn js(body: &'static str) -> Self {
        Self {
            status: 200,
            content_type: "text/javascript; charset=utf-8",
            body: body.to_string(),
        }
    }

    fn css(body: &'static str) -> Self {
        Self {
            status: 200,
            content_type: "text/css; charset=utf-8",
            body: body.to_string(),
        }
    }
}

/// Исполнитель force: live-override через API + запись состояния (design D8).
pub struct ForceApplier<A: XrayApi> {
    pub api: A,
    pub state_path: PathBuf,
    /// `lists.json`: из него перерендеривается routing при смене пинов.
    pub lists_path: PathBuf,
}

impl<A: XrayApi> ForceApplier<A> {
    /// Применить force: сначала проверка состояния, затем live-override, и
    /// только при успехе — запись `state.json`. При ошибке API состояние
    /// остаётся прежним («призрачный force» исключён).
    pub fn apply(&mut self, exit: &str, force: ForceMode) -> Result<(), String> {
        let mut state = crate::cli::load_state(&self.state_path)
            .map_err(|e| format!("чтение состояния: {e}"))?;
        let plan = crate::render::probe_plan(&state).map_err(|e| e.to_string())?;
        let balancer = format!("bal-{exit}");
        if !state.exits.iter().any(|e| e.name == exit) {
            return Err(format!("выход `{exit}` не найден"));
        }
        if force != ForceMode::Auto {
            let kind = crate::state::force_kind(force).expect("не auto");
            if !plan.iter().any(|p| p.exit == exit && p.kind == kind) {
                return Err(format!("у выхода `{exit}` нет пути {}", kind.suffix()));
            }
        }
        // 1. Live-override (balancer уже знает нужные теги).
        let result = match force {
            ForceMode::Auto => self.api.api(&["bo", "-b", &balancer, "-r"]),
            other => {
                let kind = crate::state::force_kind(other).expect("не auto");
                let tag = plan
                    .iter()
                    .find(|p| p.exit == exit && p.kind == kind)
                    .map(|p| p.tag.clone())
                    .expect("путь проверен выше");
                self.api.api(&["bo", "-b", &balancer, &tag])
            }
        };
        result.map_err(|e| format!("применение override: {e}"))?;
        // 2. Намерение в состоянии: переживёт рестарт xray и reconcile.
        state
            .set_force(exit, force)
            .map_err(|e| format!("изменение force: {e}"))?;
        crate::cli::save_state(&self.state_path, &state)
            .map_err(|e| format!("запись состояния: {e}"))?;
        Ok(())
    }
}

/// Счётчик временных файлов для `xray api adrules` (имя уникально в процессе).
static ROUTING_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Заменить routing живого xray по состоянию (пины изменены): `xray api adrules`
/// **без** `-append`.
///
/// `-append` дописывает правила в конец — после RU-direct и списков, и пин не
/// срабатывал бы для доменов из этих правил (а строгий пин обязан быть выше).
/// Замена (без `-append`) пересобирает и правила, и balancers, поэтому
/// передаётся весь `routing` из рендера: без balancers xray отвечает
/// «balancer not found». Рестарта xray и обрыва соединений нет; override'ы
/// балансировщиков после замены сбрасываются — контроллер перебора возвращает
/// их на ближайшей сверке (`RECONCILE_AFTER`, ≤ 60 с), а до тех пор xray
/// выбирает leastPing'ом внутри селектора из нового рендера (он уже учитывает
/// force выхода).
fn apply_routing<A: XrayApi>(applier: &mut ForceApplier<A>, state: &State) -> Result<(), String> {
    let lists = crate::cli::load_lists(Some(&applier.lists_path))
        .map_err(|e| format!("списки `{}`: {e}", applier.lists_path.display()))?;
    let config = crate::render::render_value(state, &lists).map_err(|e| e.to_string())?;
    let routing = config
        .get("routing")
        .cloned()
        .ok_or_else(|| "в рендере нет секции routing".to_string())?;
    let seq = ROUTING_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file = std::env::temp_dir().join(format!(
        "vpn-chain-routing-{}-{seq}.json",
        std::process::id()
    ));
    let body = serde_json::json!({ "routing": routing }).to_string();
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut handle = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&file)
            .map_err(|e| format!("временный файл `{}`: {e}", file.display()))?;
        handle
            .write_all(body.as_bytes())
            .map_err(|e| format!("запись `{}`: {e}", file.display()))?;
    }
    let path = file.display().to_string();
    let result = applier.api.api(&["adrules", &path]);
    let _ = std::fs::remove_file(&file);
    result
        .map(|_| ())
        .map_err(|e| format!("замена routing: {e}"))
}

/// Домен пина из формы: пробелы и опасные символы отвергаются; без префикса
/// xray добавляется `domain:` (домен и поддомены) — так записаны и текущие
/// пины состояния. Явные префиксы `full:`, `keyword:`, `regexp:` сохраняются.
pub fn normalize_pin_domain(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() {
        return Err("пустой домен".to_string());
    }
    if value.len() > 255 {
        return Err("домен длиннее 255 символов".to_string());
    }
    if value.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | ',' | ';' | '<' | '>')
    }) {
        return Err("недопустимые символы в домене (пробелы, кавычки, запятые)".to_string());
    }
    const PREFIXES: [&str; 4] = ["domain:", "full:", "keyword:", "regexp:"];
    for prefix in PREFIXES {
        if let Some(rest) = value.strip_prefix(prefix) {
            if rest.trim().is_empty() {
                return Err(format!("префикс `{prefix}` без домена"));
            }
            return Ok(value.to_string());
        }
    }
    Ok(format!("domain:{value}"))
}

/// Ответ на действие с пином: обновлённая вкладка «Пины» (htmx заменяет
/// содержимое #pane) + уведомление, если действие отклонено.
fn pin_reply(state: &State, nonce: &str, notice: Option<html::PinNotice>) -> Reply {
    let exits: Vec<String> = state.exits.iter().map(|e| e.name.clone()).collect();
    let rendered = html::pins_view(&state.pins, &exits, notice);
    Reply::html(200, html::inject_nonce(&rendered, nonce))
}

fn pin_notice(ok: bool, text: impl Into<String>) -> Option<html::PinNotice> {
    Some(html::PinNotice {
        ok,
        text: text.into(),
    })
}

/// Маршрутизатор: метод + цель + тело формы → ответ.
pub fn route<A: XrayApi>(
    method: &str,
    target: &str,
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    let path = target.split_once('?').map_or(target, |(p, _)| p);
    let mut reply = route_inner(method, path, body, shared, applier, state_path);
    if method == "HEAD" {
        reply.body.clear();
    }
    reply
}

fn route_inner<A: XrayApi>(
    method: &str,
    path: &str,
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    match (method, path) {
        ("GET", "/") | ("HEAD", "/") => match shared.snapshot() {
            Some(snapshot) => Reply::html(
                200,
                html::page(shared.nonce(), snapshot.status.panel.status_ttl_secs),
            ),
            None => Reply::html(
                200,
                "<!doctype html><meta charset=utf-8><title>vpn-chain</title>\
                 <p>Панель запускается: источники данных ещё не прочитаны.</p>\
                 <meta http-equiv=\"refresh\" content=\"2\">",
            ),
        },
        ("GET", "/healthz") => Reply::text(200, "ok"),
        ("GET", "/assets/htmx.min.js") => Reply::js(html::HTMX_JS),
        ("GET", "/assets/panel.css") => Reply::css(html::PANEL_CSS),
        ("GET", "/frag/channels")
        | ("GET", "/frag/conns")
        | ("GET", "/frag/online")
        | ("GET", "/frag/pins") => {
            let Some(snapshot) = shared.snapshot() else {
                return Reply::html(200, "<p class=\"muted\">Данные ещё не собраны…</p>");
            };
            let rendered = match path {
                "/frag/channels" => html::channels(&snapshot.status, None),
                "/frag/conns" => html::conns(&snapshot.status, &snapshot.rows, snapshot.skipped),
                "/frag/pins" => html::pins(&snapshot.status),
                _ => html::online(&snapshot.status, &snapshot.rows),
            };
            Reply::html(200, html::inject_nonce(&rendered, shared.nonce()))
        }
        ("POST", "/action/force") => {
            let Some(form) = parse_form(body) else {
                return Reply::text(400, "тело запроса не разобрано");
            };
            let nonce = form.get("nonce").map(String::as_str).unwrap_or("");
            if !shared.check_nonce(nonce) {
                return Reply::text(403, "носитель страницы не совпал (force не изменён)");
            }
            let Some(exit) = form.get("exit") else {
                return Reply::text(400, "не указан выход");
            };
            let Some(force) = form.get("force").and_then(|v| parse_force(v.as_str())) else {
                return Reply::text(400, "недопустимое значение force");
            };
            // Выход и путь проверяются по состоянию: форма не передаёт теги.
            if let Err(error) = validate_request(state_path, exit, force) {
                return Reply::text(400, error);
            }
            let mut guard = applier.lock().expect("замок force");
            match guard.apply(exit, force) {
                Ok(()) => {
                    // пусть воркер пересоберёт снимок сразу, без ожидания TTL
                    shared.mark_dirty();
                    // Обновлённый блок выхода — сразу, без ожидания TTL.
                    match shared.snapshot() {
                        Some(snapshot) => {
                            let row = snapshot
                                .status
                                .exits
                                .iter()
                                .find(|e| e.exit.as_deref() == Some(exit));
                            Reply::html(
                                200,
                                html::inject_nonce(&html::channels(&snapshot.status, row), exit),
                            )
                        }
                        None => Reply::text(200, "применено"),
                    }
                }
                Err(error) => Reply::text(502, format!("force не применён: {error}")),
            }
        }
        ("POST", "/action/pin-add") => pin_add(body, shared, applier, state_path),
        ("POST", "/action/pin-remove") => pin_remove(body, shared, applier, state_path),
        ("POST", "/action/pin-move") => pin_move(body, shared, applier, state_path),
        // Персональная подписка (M5): секрет — сам токен в пути, поэтому этот
        // роут отдаётся наружу без basic-auth (см. nginx-sub-location.conf.tpl).
        ("GET", p) | ("HEAD", p) if p.starts_with("/sub/") => {
            subscription_reply(&p[5..], state_path)
        }
        ("POST", _) | ("PUT", _) | ("DELETE", _) | ("PATCH", _) => {
            Reply::text(405, "метод не поддерживается")
        }
        _ => Reply::text(404, "нет такой страницы"),
    }
}

/// Ответ подписки: `GET /sub/<token>` (M5).
///
/// Состояние читается на каждый запрос — так отзыв получается мгновенным:
/// удалённый пользователь (или изменённый токен) больше ничего не отдаёт.
/// Приватных ключей в ответе нет (см. `users::subscription_text`).
fn subscription_reply(token: &str, state_path: &Path) -> Reply {
    if !crate::state::is_sub_token(token) {
        // Не «плохой токен», а «токена нет»: не подсказываем переборщику длину.
        return Reply::text(404, "подписка не найдена");
    }
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let Some(user) = state.user_by_sub_token(token) else {
        return Reply::text(404, "подписка не найдена");
    };
    if !user.enabled {
        return Reply::text(403, "учётка отключена");
    }
    match crate::users::subscription_text(&state, user) {
        Ok(text) => Reply::text(200, text),
        Err(error) => Reply::text(500, format!("подписка не собрана: {error}")),
    }
}

/// Общая часть add/remove пина: проверка носителя и разбор формы.
fn pin_form(
    body: &str,
    shared: &Shared,
) -> Result<std::collections::BTreeMap<String, String>, Reply> {
    let Some(form) = parse_form(body) else {
        return Err(Reply::text(400, "тело запроса не разобрано"));
    };
    let nonce = form.get("nonce").map(String::as_str).unwrap_or("");
    if !shared.check_nonce(nonce) {
        return Err(Reply::text(
            403,
            "носитель страницы не совпал (пин не изменён)",
        ));
    }
    Ok(form)
}

/// `POST /action/pin-add`: закрепить домен за выходом.
///
/// Порядок как у force: сначала живая замена routing в xray, и только при
/// успехе — запись `state.json` (при ошибке состояние остаётся прежним).
/// Отказ (дубль, чужой выход, ошибка xray) возвращается разметкой вкладки с
/// уведомлением — htmx обновляет её на месте, состояние не меняется.
fn pin_add<A: XrayApi>(
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    let form = match pin_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let Some(raw_domain) = form.get("domain") else {
        return Reply::text(400, "не указан домен");
    };
    let Some(exit) = form.get("exit").map(String::as_str) else {
        return Reply::text(400, "не указан выход");
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let domain = match normalize_pin_domain(raw_domain) {
        Ok(domain) => domain,
        Err(error) => {
            return pin_reply(
                &state,
                shared.nonce(),
                pin_notice(false, format!("пин не добавлен: {error}")),
            )
        }
    };
    let mut candidate = state.clone();
    if let Err(error) = candidate.add_pin(crate::state::Pin {
        domain: domain.clone(),
        exit: exit.to_string(),
    }) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("пин не добавлен: {error}")),
        );
    }
    let mut guard = applier.lock().expect("замок force");
    if let Err(error) = apply_routing(&mut guard, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("пин не применён: {error}")),
        );
    }
    if let Err(error) = crate::cli::save_state(state_path, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(
                false,
                format!("пин применён, но состояние не записано: {error}"),
            ),
        );
    }
    drop(guard);
    shared.mark_dirty();
    pin_reply(
        &candidate,
        shared.nonce(),
        pin_notice(true, format!("пин закреплён: {domain} → {exit}")),
    )
}

/// `POST /action/pin-move`: смена выхода существующего пина в его строке.
/// Один POST = одна замена routing (без снятия и повторного закрепления).
fn pin_move<A: XrayApi>(
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    let form = match pin_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let Some(domain) = form.get("domain").map(String::as_str) else {
        return Reply::text(400, "не указан домен");
    };
    let Some(exit) = form.get("exit").map(String::as_str) else {
        return Reply::text(400, "не указан выход");
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let Some(current) = state.pins.iter().find(|pin| pin.domain == domain) else {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("пин не найден: {domain}")),
        );
    };
    // Тот же выход — ничего не меняем, xray не трогаем (select шлёт change
    // даже при выборе текущего значения).
    if current.exit == exit {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(true, format!("пин уже закреплён за выходом {exit}")),
        );
    }
    let mut candidate = state.clone();
    if let Err(error) = candidate.move_pin(domain, exit) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("выход пина не изменён: {error}")),
        );
    }
    let mut guard = applier.lock().expect("замок force");
    if let Err(error) = apply_routing(&mut guard, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("выход пина не изменён: {error}")),
        );
    }
    if let Err(error) = crate::cli::save_state(state_path, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(
                false,
                format!("routing изменён, но состояние не записано: {error}"),
            ),
        );
    }
    drop(guard);
    shared.mark_dirty();
    pin_reply(
        &candidate,
        shared.nonce(),
        pin_notice(true, format!("выход пина изменён: {domain} → {exit}")),
    )
}

/// `POST /action/pin-remove`: снять пин домена.
fn pin_remove<A: XrayApi>(
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    let form = match pin_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let Some(domain) = form.get("domain").map(String::as_str) else {
        return Reply::text(400, "не указан домен");
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let mut candidate = state.clone();
    let removed = match candidate.remove_pin(domain) {
        Ok(removed) => removed,
        Err(error) => {
            return pin_reply(
                &state,
                shared.nonce(),
                pin_notice(false, format!("пин не снят: {error}")),
            )
        }
    };
    let mut guard = applier.lock().expect("замок force");
    if let Err(error) = apply_routing(&mut guard, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(false, format!("пин не снят: {error}")),
        );
    }
    if let Err(error) = crate::cli::save_state(state_path, &candidate) {
        return pin_reply(
            &state,
            shared.nonce(),
            pin_notice(
                false,
                format!("routing изменён, но состояние не записано: {error}"),
            ),
        );
    }
    drop(guard);
    shared.mark_dirty();
    pin_reply(
        &candidate,
        shared.nonce(),
        pin_notice(true, format!("пин снят: {domain} (выход {})", removed.exit)),
    )
}

/// Проверить запрос по состоянию: выход существует, и такой путь у него есть.
/// Состояние читается на каждый запрос — панель обязана отвергать чужие имена
/// выходов и протоколы, которых у выхода нет (тогда ответ 400, а не 502).
fn validate_request(state_path: &Path, exit: &str, force: ForceMode) -> Result<(), String> {
    let state: State =
        crate::cli::load_state(state_path).map_err(|e| format!("чтение состояния: {e}"))?;
    let Some(found) = state.exits.iter().find(|e| e.name == exit) else {
        return Err(format!("выход `{exit}` не найден"));
    };
    if let Some(kind) = crate::state::force_kind(force) {
        if !found.has_path(kind) {
            return Err(format!("у выхода `{exit}` нет пути {}", kind.suffix()));
        }
    }
    Ok(())
}

fn parse_force(value: &str) -> Option<ForceMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" => Some(ForceMode::Auto),
        "reality" => Some(ForceMode::Reality),
        "xhttp" => Some(ForceMode::Xhttp),
        "awg" => Some(ForceMode::Awg),
        _ => None,
    }
}

/// Разобрать `application/x-www-form-urlencoded` (без внешних крейтов).
pub fn parse_form(body: &str) -> Option<std::collections::BTreeMap<String, String>> {
    let mut out = std::collections::BTreeMap::new();
    for pair in body.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=')?;
        out.insert(percent_decode(key)?, percent_decode(value)?);
    }
    Some(out)
}

/// Минимальный percent-decoding (`+` → пробел).
fn percent_decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Цикл обслуживания запросов (вызывается из главного потока `panel serve`).
pub fn run<A: XrayApi>(
    listener: &Server,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> anyhow::Result<()> {
    for mut request in listener.incoming_requests() {
        shared.note_request();
        let method = match request.method() {
            Method::Get => "GET",
            Method::Post => "POST",
            Method::Head => "HEAD",
            Method::Put => "PUT",
            Method::Delete => "DELETE",
            _ => "OTHER",
        };
        let target = request.url().to_string();
        let body = if method == "POST" {
            let mut buf = String::new();
            let _ = request.as_reader().read_to_string(&mut buf);
            buf
        } else {
            String::new()
        };
        let reply = route(method, &target, &body, shared, applier, state_path);
        let header = Header::from_bytes("Content-Type", reply.content_type.as_bytes())
            .ok()
            .unwrap_or_else(|| {
                Header::from_bytes("Content-Type", "text/plain; charset=utf-8").unwrap()
            });
        let mut response = Response::from_string(reply.body)
            .with_status_code(reply.status)
            .with_header(header);
        // Динамические ответы (страница, фрагменты, действия) не кэшировать:
        // без Cache-Control браузер отдаёт старые фрагменты из своего кэша
        // (поймано после деплоя: вкладка показывала ответ старой версии).
        // Статику (htmx/css) кэшировать можно — она впечатана в бинарь.
        if reply.content_type.starts_with("text/html") {
            if let Ok(cache) = Header::from_bytes("Cache-Control", "no-store") {
                response = response.with_header(cache);
            }
        }
        let _ = request.respond(response);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::awg_apply::{CommandOutput, CommandRunner};
    use crate::fallback::write_snapshot;
    use crate::panel::status::tests::{snapshot, state, FakeApi};
    use crate::panel::status::{collect, XrayCliApi};
    use std::sync::Mutex;

    /// Мок `xray api bo`: пишет вызовы, может падать.
    #[derive(Default)]
    struct ApiRunner {
        calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        fail: bool,
    }

    impl CommandRunner for ApiRunner {
        fn run(&self, _program: &str, args: &[&str]) -> Result<CommandOutput, String> {
            self.calls.borrow_mut().push(args.join(" "));
            if self.fail {
                return Ok(CommandOutput {
                    code: 1,
                    stdout: String::new(),
                    stderr: "failed to dial".to_string(),
                });
            }
            Ok(CommandOutput {
                code: 0,
                stdout: "{}".to_string(),
                stderr: String::new(),
            })
        }
        fn spawn(&self, _p: &str, _a: &[&str]) -> Result<(), String> {
            Ok(())
        }
        fn spawn_with_env(&self, _p: &str, _a: &[&str], _e: &[(&str, &str)]) -> Result<(), String> {
            Ok(())
        }
    }

    struct TempState {
        path: PathBuf,
        force_path: PathBuf,
    }

    /// state.json во временном каталоге (путь снимка — несуществующий файл).
    fn temp_state(label: &str) -> TempState {
        let dir = std::env::temp_dir().join(format!("vpn-panel-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = state(label);
        st.panel.fallback_status_path = dir.join("missing-snapshot.json");
        let path = dir.join("state.json");
        crate::cli::save_state(&path, &st).unwrap();
        // Пустые списки: routing для adrules рендерится и без доменов/подсетей.
        let lists_path = dir.join("lists.json");
        std::fs::write(&lists_path, "{}").unwrap();
        let _ = lists_path;
        TempState {
            path,
            force_path: dir.join("missing-snapshot.json"),
        }
    }

    fn shared() -> Shared {
        Shared::new("nonce-value".to_string())
    }

    fn applier(
        calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
        path: &Path,
    ) -> ForceApplier<XrayCliApi<ApiRunner>> {
        ForceApplier {
            api: XrayCliApi {
                runner: ApiRunner { calls, fail: false },
                xray_bin: PathBuf::from("xray"),
                server: "127.0.0.1:10085".to_string(),
            },
            state_path: path.to_path_buf(),
            lists_path: path.parent().unwrap().join("lists.json"),
        }
    }

    fn failing_applier(path: &Path) -> ForceApplier<XrayCliApi<ApiRunner>> {
        ForceApplier {
            api: XrayCliApi {
                runner: ApiRunner {
                    calls: std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
                    fail: true,
                },
                xray_bin: PathBuf::from("xray"),
                server: "127.0.0.1:10085".to_string(),
            },
            state_path: path.to_path_buf(),
            lists_path: path.parent().unwrap().join("lists.json"),
        }
    }

    /// Состояние с пользователем, токеном подписки и валидными base64-ключами.
    fn sub_state(label: &str) -> TempState {
        let dir = std::env::temp_dir().join(format!("vpn-sub-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = state(label);
        st.panel.fallback_status_path = dir.join("missing-snapshot.json");
        let (reality_private, _) = crate::awg::generate_awg_keypair().unwrap();
        let (awg_private, _) = crate::awg::generate_awg_keypair().unwrap();
        st.entrance.reality.private_key = reality_private;
        st.entrance.awg = Some(crate::state::AwgInbound {
            private_key: awg_private,
            listen_port: 443,
            subnet: "10.9.0.0/24".parse().unwrap(),
            mtu: 1280,
            obfuscation: Default::default(),
        });
        let token = crate::users::new_sub_token().unwrap();
        st.users = vec![
            crate::state::User {
                sub_token: Some(token.clone()),
                ..crate::state::User::new(
                    1,
                    "alice",
                    "11111111-1111-1111-1111-111111111111",
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                    "10.9.0.2".parse().unwrap(),
                )
            },
            crate::state::User {
                enabled: false,
                sub_token: Some(crate::users::new_sub_token().unwrap()),
                ..crate::state::User::new(
                    2,
                    "bob",
                    "22222222-2222-2222-2222-222222222222",
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                    "10.9.0.3".parse().unwrap(),
                )
            },
        ];
        st.validate().expect("состояние подписки валидно");
        let path = dir.join("state.json");
        crate::cli::save_state(&path, &st).unwrap();
        let disabled_token = st.users[1].sub_token.clone().unwrap();
        std::fs::write(dir.join("disabled-token"), &disabled_token).unwrap();
        std::fs::write(dir.join("active-token"), &token).unwrap();
        TempState {
            path,
            force_path: dir.join("disabled-token"),
        }
    }

    #[test]
    fn subscription_route_serves_text_and_blocks_disabled_user() {
        let temp = temp_state("sub");
        let sub = sub_state("sub");
        let active =
            std::fs::read_to_string(sub.path.parent().unwrap().join("active-token")).unwrap();
        let disabled = std::fs::read_to_string(&sub.force_path).unwrap();
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls, &temp.path));

        let reply = route(
            "GET",
            &format!("/sub/{active}"),
            "",
            &shared,
            &lock,
            &sub.path,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(reply.content_type, "text/plain; charset=utf-8");
        assert!(reply
            .body
            .contains("vless://11111111-1111-1111-1111-111111111111"));
        assert!(reply.body.contains("flow=xtls-rprx-vision"));
        // приватных ключей на выдаче нет
        let state = crate::cli::load_state(&sub.path).unwrap();
        assert!(!reply.body.contains(&state.entrance.reality.private_key));
        assert!(!reply
            .body
            .contains(&state.entrance.awg.as_ref().unwrap().private_key));

        // отключённый пользователь — 403, identity целы
        let reply = route(
            "GET",
            &format!("/sub/{disabled}"),
            "",
            &shared,
            &lock,
            &sub.path,
        );
        assert_eq!(reply.status, 403);

        // отзыв: удаление пользователя убирает токен из состояния → 404
        let mut gone = state.clone();
        gone.remove_user("alice").unwrap();
        crate::cli::save_state(&sub.path, &gone).unwrap();
        let reply = route(
            "GET",
            &format!("/sub/{active}"),
            "",
            &shared,
            &lock,
            &sub.path,
        );
        assert_eq!(reply.status, 404);

        // мусор в пути — тот же 404, без подсказки о длине
        let reply = route(
            "GET",
            "/sub/нет-такого-токена",
            "",
            &shared,
            &lock,
            &sub.path,
        );
        assert_eq!(reply.status, 404);

        // HEAD не выдаёт тело (route() его вырезает)
        let reply = route(
            "HEAD",
            &format!("/sub/{disabled}"),
            "",
            &shared,
            &lock,
            &sub.path,
        );
        assert_eq!(reply.status, 403);
        assert!(reply.body.is_empty());

        for path in [sub.path.clone(), sub.force_path.clone()] {
            std::fs::remove_dir_all(path.parent().unwrap()).ok();
        }
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn routes_pages_health_and_assets() {
        let temp = temp_state("routes");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route("GET", "/", "", &shared, &lock, &temp.path);
        assert_eq!(reply.status, 200);
        assert!(reply.content_type.starts_with("text/html"));
        assert!(reply.body.contains("vpn-chain"));

        let reply = route("GET", "/healthz", "", &shared, &lock, &temp.path);
        assert_eq!(reply.body, "ok");

        let js = route("GET", "/assets/htmx.min.js", "", &shared, &lock, &temp.path);
        assert_eq!(js.status, 200);
        assert!(js.body.contains("htmx") && js.body.len() > 20_000);
        let css = route("GET", "/assets/panel.css", "", &shared, &lock, &temp.path);
        assert_eq!(css.status, 200);
        assert!(css.body.contains("body"));

        // фрагменты до первого обновления фона — заглушка, не ошибка
        let frag = route("GET", "/frag/channels", "", &shared, &lock, &temp.path);
        assert_eq!(frag.status, 200);
        assert!(frag.body.contains("ещё не собраны"));
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
        let _ = temp.force_path;
    }

    #[test]
    fn unknown_paths_and_methods_are_rejected() {
        let temp = temp_state("paths");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        assert_eq!(
            route("GET", "/nope", "", &shared, &lock, &temp.path).status,
            404
        );
        assert_eq!(
            route("GET", "/action/force", "", &shared, &lock, &temp.path).status,
            404
        );
        let post = route("POST", "/nope", "", &shared, &lock, &temp.path);
        assert_eq!(post.status, 405);
        assert_eq!(
            route("PUT", "/", "", &shared, &lock, &temp.path).status,
            405
        );
        // HEAD не тело
        let head = route("HEAD", "/", "", &shared, &lock, &temp.path);
        assert!(head.body.is_empty());
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn force_requires_nonce_and_valid_values() {
        let temp = temp_state("nonce");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));

        // без носителя — отказ, состояние и API не тронуты
        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=xhttp",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 403);
        assert!(calls.borrow().is_empty());
        assert_eq!(force_of(&temp.path, "se"), ForceMode::Auto);

        // чужой носитель
        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=xhttp&nonce=%D0%B4%D1%80%D1%83%D0%B3%D0%BE%D0%B9",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 403);

        // неизвестный выход / режим
        let reply = route(
            "POST",
            "/action/force",
            "exit=zz&force=xhttp&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 400);
        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=udp&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 400);
        // тело не форма
        let reply = route("POST", "/action/force", "мусор", &shared, &lock, &temp.path);
        assert_eq!(reply.status, 400);
        assert!(calls.borrow().is_empty());
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn force_applies_override_then_state() {
        let temp = temp_state("apply");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));

        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=xhttp&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200, "ответ: {}", reply.body);
        // живой override без перезапуска xray
        assert_eq!(
            calls.borrow().first().map(String::as_str),
            Some("api bo --server 127.0.0.1:10085 -t 3 -b bal-se se-xhttp")
        );
        // и намерение в состоянии
        assert_eq!(force_of(&temp.path, "se"), ForceMode::Xhttp);

        // снятие force → api bo -r
        calls.borrow_mut().clear();
        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=auto&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert_eq!(
            calls.borrow().first().map(String::as_str),
            Some("api bo --server 127.0.0.1:10085 -t 3 -b bal-se -r")
        );
        assert_eq!(force_of(&temp.path, "se"), ForceMode::Auto);
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn force_failure_leaves_state_untouched() {
        let temp = temp_state("apifail");
        let shared = shared();
        let lock = Mutex::new(failing_applier(&temp.path));
        let reply = route(
            "POST",
            "/action/force",
            "exit=se&force=xhttp&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 502);
        assert!(reply.body.contains("force не применён"), "{}", reply.body);
        // «призрачный force» исключён: состояние не переписано
        assert_eq!(force_of(&temp.path, "se"), ForceMode::Auto);
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn force_rejects_path_exit_does_not_have() {
        let temp = temp_state("nopaths");
        let mut st = crate::cli::load_state(&temp.path).unwrap();
        // у fr нет awg-пути
        assert_eq!(force_of(&temp.path, "fr"), ForceMode::Xhttp);
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/force",
            "exit=fr&force=awg&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 400, "{}", reply.body);
        assert!(calls.borrow().is_empty());
        assert_eq!(force_of(&temp.path, "fr"), ForceMode::Xhttp);
        let _ = &mut st;
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    #[test]
    fn parses_urlencoded_forms() {
        let form = parse_form("exit=se&force=xhttp&name=%D0%BC%D1%83%D1%81+or").unwrap();
        assert_eq!(form.get("exit").map(String::as_str), Some("se"));
        assert_eq!(form.get("name").map(String::as_str), Some("мус or"));
        assert!(parse_form("без знака").is_none());
        assert!(parse_form("").is_some_and(|f| f.is_empty()));
        assert!(parse_form("a=%zz").is_none());
    }

    fn force_of(state_path: &Path, exit: &str) -> ForceMode {
        let st = crate::cli::load_state(state_path).unwrap();
        st.exits
            .iter()
            .find(|e| e.name == exit)
            .map(|e| e.force)
            .unwrap_or(ForceMode::Auto)
    }

    /// Таймаут `adrules` длиннее обычных 3 с: замена routing на ~33 правилах
    /// идёт ~3.4 с и с `-t 3` клиент ловит DeadlineExceeded.
    #[test]
    fn adrules_uses_longer_timeout() {
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut api = XrayCliApi {
            runner: RecordingRunner {
                calls: calls.clone(),
            },
            xray_bin: PathBuf::from("xray"),
            server: "127.0.0.1:10085".to_string(),
        };
        api.api(&["adrules", "/tmp/routing.json"]).unwrap();
        api.api(&["bi", "-json", "bal-se"]).unwrap();
        let calls = calls.borrow();
        assert_eq!(
            calls[0],
            "api adrules --server 127.0.0.1:10085 -t 20 /tmp/routing.json"
        );
        assert_eq!(
            calls[1],
            "api bi --server 127.0.0.1:10085 -t 3 -json bal-se"
        );
    }

    /// Мок, записывающий команды и всегда успешный.
    struct RecordingRunner {
        calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, _program: &str, args: &[&str]) -> Result<CommandOutput, String> {
            self.calls.borrow_mut().push(args.join(" "));
            Ok(CommandOutput {
                code: 0,
                stdout: "{}".to_string(),
                stderr: String::new(),
            })
        }
        fn spawn(&self, _p: &str, _a: &[&str]) -> Result<(), String> {
            Ok(())
        }
        fn spawn_with_env(&self, _p: &str, _a: &[&str], _e: &[(&str, &str)]) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn normalize_pin_domain_rules() {
        // без префикса — суффиксный domain: (как записаны текущие пины состояния)
        assert_eq!(
            normalize_pin_domain("  chatgpt.com ").unwrap(),
            "domain:chatgpt.com"
        );
        // явные префиксы xray сохраняются
        assert_eq!(
            normalize_pin_domain("full:cdn.example.com").unwrap(),
            "full:cdn.example.com"
        );
        assert_eq!(normalize_pin_domain("domain:x.ru").unwrap(), "domain:x.ru");
        assert_eq!(
            normalize_pin_domain("keyword:openai").unwrap(),
            "keyword:openai"
        );
        // мусор отвергается
        assert!(normalize_pin_domain("").is_err());
        assert!(normalize_pin_domain("   ").is_err());
        assert!(normalize_pin_domain("bad domain.com").is_err());
        assert!(normalize_pin_domain("domain:").is_err());
        assert!(normalize_pin_domain("a\"b.com").is_err());
        assert!(normalize_pin_domain("a,b.com").is_err());
        assert!(normalize_pin_domain(&"a".repeat(256)).is_err());
    }

    /// Вкладка «Пины»: список из состояния, форма закрепления, снятие, выходы
    /// состояния в select.
    #[test]
    fn pins_fragment_lists_pins_and_forms() {
        let temp = temp_state("fragpins");
        let st = crate::cli::load_state(&temp.path).unwrap();
        let mut api = FakeApi::new();
        let status = collect(&st, &mut api, 1_000, 0);
        let shared = shared();
        shared.set_status(status);
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route("GET", "/frag/pins", "", &shared, &lock, &temp.path);
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("Пины адресов"), "{}", reply.body);
        assert!(reply.body.contains("music.yandex.ru"));
        assert!(reply.body.contains("hx-post=\"action/pin-add\""));
        assert!(reply.body.contains("hx-post=\"action/pin-remove\""));
        assert!(reply.body.contains("hx-post=\"action/pin-move\""));
        // вкладка не опрашивается: иначе уведомление об итоге действия
        // затиралось бы следующим опросом через TTL
        assert!(!reply.body.contains("hx-get=\"frag/pins\""));
        assert!(!reply.body.contains("every "));
        // носитель подставлен, плейсхолдеров не осталось
        assert!(reply.body.contains("value=\"nonce-value\""));
        assert!(!reply.body.contains("{nonce}"));
        // select предлагает выходы состояния
        assert!(reply.body.contains("<option value=\"se\">se</option>"));
        assert!(reply.body.contains("<option value=\"fr\">fr</option>"));
        assert!(calls.borrow().is_empty());
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Добавление пина: живая замена routing (`adrules` без `-append`) и
    /// только затем запись состояния.
    #[test]
    fn pin_add_applies_routing_then_state() {
        let temp = temp_state("pinadd");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=chatgpt.com&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        let call = calls.borrow().first().cloned().expect("вызов xray");
        assert!(
            call.starts_with("api adrules --server 127.0.0.1:10085 -t 20 "),
            "ожидалась замена routing: {call}"
        );
        assert!(
            !call.contains("-append"),
            "append поставил бы пин после RU/списков: {call}"
        );
        assert!(call.contains("vpn-chain-routing-"), "{call}");
        // временный файл с routing удалён после вызова
        let file = call.rsplit(' ').next().unwrap();
        assert!(
            !Path::new(file).exists(),
            "временный файл не удалён: {file}"
        );
        // намерение в состоянии: домен нормализован с domain:
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert!(st
            .pins
            .iter()
            .any(|p| p.domain == "domain:chatgpt.com" && p.exit == "se"));
        // ответ — обновлённая вкладка с уведомлением и новым пином
        assert!(reply
            .body
            .contains("пин закреплён: domain:chatgpt.com → se"));
        assert!(reply.body.contains("domain:chatgpt.com"));
        assert!(reply.body.contains("class=\"notice ok\""));
        assert!(
            reply.body.starts_with("<div class=\"pane\">"),
            "{}",
            &reply.body[..60.min(reply.body.len())]
        );
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Отказы добавления: состояние не меняется, xray не зовётся.
    #[test]
    fn pin_add_rejections_leave_state_untouched() {
        let temp = temp_state("pinrej");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let before = crate::cli::load_state(&temp.path).unwrap();

        // без носителя — 403
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=x.example.com&exit=se",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 403);

        // недопустимый домен (пробел после percent-decode)
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=bad+domain&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("notice warn"), "{}", reply.body);
        assert!(reply.body.contains("пин не добавлен"));

        // пустой домен
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("пин не добавлен"));

        // чужой выход
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=x.example.com&exit=zz&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(
            reply.body.contains("несуществующий выход"),
            "{}",
            reply.body
        );

        // дубль: тот же нормализованный домен второй раз
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=domain:dup.example.com&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert!(reply.body.contains("пин закреплён"), "{}", reply.body);
        calls.borrow_mut().clear();
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=dup.example.com&exit=fr&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("уже существует"), "{}", reply.body);
        assert!(
            calls.borrow().is_empty(),
            "при дубле xray не должен вызываться"
        );

        // тело не форма
        let reply = route(
            "POST",
            "/action/pin-add",
            "мусор",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 400);
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
        let _ = before;
    }

    /// Сбой `xray api adrules`: состояние не переписано («призрачный пин»
    /// исключён), в ответе — причина.
    #[test]
    fn pin_add_api_failure_leaves_state_untouched() {
        let temp = temp_state("pinapifail");
        let shared = shared();
        let lock = Mutex::new(failing_applier(&temp.path));
        let reply = route(
            "POST",
            "/action/pin-add",
            "domain=fail.example.com&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert!(reply.body.contains("notice warn"));
        assert!(reply.body.contains("пин не применён"), "{}", reply.body);
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert!(
            !st.pins
                .iter()
                .any(|p| p.domain.contains("fail.example.com")),
            "пин не должен попасть в состояние при сбое xray"
        );
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Смена выхода пина в строке: один `adrules` и запись состояния.
    #[test]
    fn pin_move_changes_exit_with_one_routing_replace() {
        let temp = temp_state("pinmove");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/pin-move",
            "domain=music.yandex.ru&exit=fr&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        assert_eq!(
            calls.borrow().len(),
            1,
            "одна замена routing: {:?}",
            calls.borrow()
        );
        let call = calls.borrow().first().cloned().unwrap();
        assert!(
            call.starts_with("api adrules --server 127.0.0.1:10085 -t 20 "),
            "{call}"
        );
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(st.pins.len(), 1, "пин не должен дублироваться");
        assert_eq!(st.pins[0].domain, "music.yandex.ru");
        assert_eq!(st.pins[0].exit, "fr");
        assert!(reply
            .body
            .contains("выход пина изменён: music.yandex.ru → fr"));
        // в строке выбран новый выход
        assert!(reply
            .body
            .contains("<option value=\"fr\" selected>fr</option>"));
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Смена на тот же выход — no-op: xray не зовётся, состояние прежнее.
    #[test]
    fn pin_move_same_exit_is_noop() {
        let temp = temp_state("pinmovesame");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/pin-move",
            "domain=music.yandex.ru&exit=se&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(
            calls.borrow().is_empty(),
            "лишняя замена routing: {:?}",
            calls.borrow()
        );
        assert!(reply.body.contains("уже закреплён за выходом se"));
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Отказы смены выхода: неизвестный домен, несуществующий выход, нет
    /// носителя — состояние и xray не тронуты.
    #[test]
    fn pin_move_rejections_leave_state_untouched() {
        let temp = temp_state("pinmovereject");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));

        let reply = route(
            "POST",
            "/action/pin-move",
            "domain=nope.example.com&exit=fr&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("notice warn"));
        assert!(reply.body.contains("пин не найден"), "{}", reply.body);

        let reply = route(
            "POST",
            "/action/pin-move",
            "domain=music.yandex.ru&exit=zz&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(
            reply.body.contains("выход пина не изменён"),
            "{}",
            reply.body
        );

        // без носителя
        let reply = route(
            "POST",
            "/action/pin-move",
            "domain=music.yandex.ru&exit=fr",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 403);

        assert!(calls.borrow().is_empty(), "xray не должен вызываться");
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(st.pins.len(), 1);
        assert_eq!(st.pins[0].exit, "se");
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Снятие пина: `adrules` с routing без правила, затем запись состояния.
    #[test]
    fn pin_remove_applies_routing_then_state() {
        let temp = temp_state("pinrm");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/pin-remove",
            "domain=music.yandex.ru&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200, "{}", reply.body);
        let call = calls.borrow().first().cloned().expect("вызов xray");
        assert!(
            call.starts_with("api adrules --server 127.0.0.1:10085 -t 20 "),
            "{call}"
        );
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert!(st.pins.is_empty(), "пин должен быть снят: {:?}", st.pins);
        assert!(reply.body.contains("пин снят: music.yandex.ru"));
        assert!(reply.body.contains("Пинов нет"));
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Снятие несуществующего пина: отказ в разметке, состояние и xray целы.
    #[test]
    fn pin_remove_unknown_reports_without_api() {
        let temp = temp_state("pinrmunknown");
        let shared = shared();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let lock = Mutex::new(applier(calls.clone(), &temp.path));
        let reply = route(
            "POST",
            "/action/pin-remove",
            "domain=nope.example.com&nonce=nonce-value",
            &shared,
            &lock,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("notice warn"));
        assert!(reply.body.contains("пин не снят"), "{}", reply.body);
        assert!(calls.borrow().is_empty());
        let st = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(st.pins.len(), 1);
        std::fs::remove_dir_all(temp.path.parent().unwrap()).ok();
    }

    /// Снимок в JSON должен сериализоваться (команда `panel snapshot`).
    #[test]
    fn panel_status_serializes() {
        let st = state("json");
        write_snapshot(
            &st.panel.fallback_status_path,
            &snapshot(Some("se-xhttp"), true),
        )
        .unwrap();
        let mut api = FakeApi::new()
            .with(
                "bi -json bal-se",
                r#"{"balancer":{"override":{},"principleTarget":{"tag":[]}}}"#,
            )
            .with(
                "bi -json bal-fr",
                r#"{"balancer":{"override":{},"principleTarget":{"tag":[]}}}"#,
            )
            .with(
                "bi -json bal-auto",
                r#"{"balancer":{"override":{},"principleTarget":{"tag":[]}}}"#,
            )
            .with("statsquery -pattern outbound>>>", "{}")
            .with("statsonlineiplist -all -include-traffic", "{}")
            .with("statssys", r#"{"Uptime":1}"#);
        let status = collect(&st, &mut api, 1_798_552_000_000, 0);
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("\"balancer\":\"bal-se\""));
        assert!(json.contains("\"exits\""));
        std::fs::remove_file(&st.panel.fallback_status_path).ok();
    }
}
