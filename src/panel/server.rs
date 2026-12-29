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
        ("GET", "/frag/channels") | ("GET", "/frag/conns") | ("GET", "/frag/online") => {
            let Some(snapshot) = shared.snapshot() else {
                return Reply::html(200, "<p class=\"muted\">Данные ещё не собраны…</p>");
            };
            let rendered = match path {
                "/frag/channels" => html::channels(&snapshot.status, None),
                "/frag/conns" => html::conns(&snapshot.status, &snapshot.rows, snapshot.skipped),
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
        ("POST", _) | ("PUT", _) | ("DELETE", _) | ("PATCH", _) => {
            Reply::text(405, "метод не поддерживается")
        }
        _ => Reply::text(404, "нет такой страницы"),
    }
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
        let response = Response::from_string(reply.body)
            .with_status_code(reply.status)
            .with_header(header);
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
        }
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
