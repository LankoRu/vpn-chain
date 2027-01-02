//! HTTP-слой панели: маршруты, статика, единственное управляющее действие.
//!
//! `route()` — чистая функция (метод + путь + тело → ответ), поэтому тесты
//! проверяют маршруты без сокета. `run()` — цикл tiny_http поверх неё.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tiny_http::{Header, Method, Response, Server};

use crate::awg_apply::CommandRunner;
use crate::cli::{RestarterProvider, ValidatorProvider};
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
    /// Дополнительные заголовки (выдача файлов: Content-Disposition,
    /// Cache-Control для секретов).
    pub headers: Vec<(String, String)>,
}

impl Reply {
    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: body.into(),
            headers: Vec::new(),
        }
    }

    fn html(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
            headers: Vec::new(),
        }
    }

    fn js(body: &'static str) -> Self {
        Self {
            status: 200,
            content_type: "text/javascript; charset=utf-8",
            body: body.to_string(),
            headers: Vec::new(),
        }
    }

    fn css(body: &'static str) -> Self {
        Self {
            status: 200,
            content_type: "text/css; charset=utf-8",
            body: body.to_string(),
            headers: Vec::new(),
        }
    }

    /// Добавить заголовок ответа (builder).
    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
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

/// Маршрутизатор: метод + цель + тело формы → ответ (без применения конфига:
/// режим панели только-чтение, как до вкладки «Пользователи»).
pub fn route<A: XrayApi>(
    method: &str,
    target: &str,
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
) -> Reply {
    route_ctx(
        method,
        target,
        body,
        shared,
        applier,
        state_path,
        &UsersCtx::default(),
    )
}

/// То же, но с контекстом вкладки «Пользователи» (применение конфига и основа
/// URL подписки приходят из параметров `panel serve`).
pub fn route_ctx<A: XrayApi>(
    method: &str,
    target: &str,
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
    ctx: &UsersCtx,
) -> Reply {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    let mut reply = route_inner(method, path, query, body, shared, applier, state_path, ctx);
    if method == "HEAD" {
        reply.body.clear();
    }
    reply
}

#[allow(clippy::too_many_arguments)]
fn route_inner<A: XrayApi>(
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    shared: &Shared,
    applier: &Mutex<ForceApplier<A>>,
    state_path: &Path,
    ctx: &UsersCtx,
) -> Reply {
    match (method, path) {
        ("GET", "/") | ("HEAD", "/") => match shared.snapshot() {
            Some(snapshot) => Reply::html(
                200,
                html::page(shared.nonce(), snapshot.status.panel.status_ttl_secs),
            ),
            // Нет снимка (xray/снимок перебора ещё не прочитаны или лежат):
            // страница обязана оставаться рабочей — с носителем страницы,
            // иначе вкладка «Пользователи» не сможет ничего изменить.
            None => {
                let stub = "<!doctype html><html lang=\"ru\"><head><meta charset=utf-8>\
                     <title>vpn-chain</title><meta name=\"panel-nonce\" content=\"{nonce}\">\
                     </head><body><p>Панель запускается: источники данных ещё не прочитаны.</p>\
                     <meta http-equiv=\"refresh\" content=\"2\"></body></html>";
                Reply::html(200, html::inject_nonce(stub, shared.nonce()))
            }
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
                "/frag/conns" => html::conns(
                    &snapshot.status,
                    &snapshot.rows,
                    snapshot.skipped,
                    snapshot.probes,
                ),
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
        // Вкладка «Пользователи» (M5 из UI): чтение — GET, изменения — POST с
        // носителем страницы, как у пинов.
        ("GET", "/frag/rail") | ("HEAD", "/frag/rail") => {
            rail_reply(shared, state_path, ctx, Vec::new())
        }
        ("GET", "/frag/users") | ("HEAD", "/frag/users") => {
            users_reply(state_path, shared, ctx, None)
        }
        ("GET", "/frag/user-new") | ("HEAD", "/frag/user-new") => {
            user_new_frag(state_path, shared, ctx)
        }
        ("GET", "/frag/user-edit") | ("HEAD", "/frag/user-edit") => {
            user_edit_frag(query, state_path, shared, ctx)
        }
        ("POST", "/action/user-add") => user_add(body, shared, state_path, ctx),
        ("POST", "/action/user-rename") => user_rename(body, shared, state_path, ctx),
        ("POST", "/action/user-enable") => user_toggle(body, shared, state_path, ctx, true),
        ("POST", "/action/user-disable") => user_toggle(body, shared, state_path, ctx, false),
        ("POST", "/action/user-remove") => user_remove(body, shared, state_path, ctx),
        ("POST", "/action/user-sub") => user_sub(body, shared, state_path, ctx),
        ("POST", "/action/user-token-reset") => user_token_reset(body, shared, state_path, ctx),
        ("POST", "/action/user-awg-issue") => user_awg_issue(body, shared, state_path, ctx),
        ("POST", "/action/users-apply") => users_apply(body, shared, state_path, ctx),
        ("GET", "/awg-conf") => awg_conf_reply(query, state_path, shared),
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

/// `GET /awg-conf?user=<имя|id>&nonce=<токен>`: выдача файла конфига
/// AmneziaWG для учётки — тот же импортируемый конфиг, что показан текстом
/// в диалоге. Только чтение: пара хранится в state с момента выпуска
/// (`user add` без `--public-key`, «Выпустить конфиг AWG» или CLI
/// `awg client`); GET ничего не меняет. Ротация — отдельное действие
/// `POST /action/user-awg-issue`.
fn awg_conf_reply(query: &str, state_path: &Path, shared: &Shared) -> Reply {
    let form = parse_form(query).unwrap_or_default();
    if !shared.check_nonce(form.get("nonce").map(String::as_str).unwrap_or("")) {
        return Reply::text(403, "носитель страницы не совпал (состояние не изменено)");
    }
    let needle = match form.get("user").map(|value| value.trim().to_string()) {
        Some(value) if !value.is_empty() => value,
        _ => return Reply::text(400, "не указан пользователь"),
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let (name, id, client_private) = match state.find_user(&needle) {
        Ok(user) => (
            user.name.clone(),
            user.id,
            user.awg_client_private_key.clone(),
        ),
        Err(_) => return Reply::text(404, "пользователь не найден"),
    };
    let Some(client_private) = client_private else {
        return Reply::text(
            409,
            "конфиг не выпущен: ключи на стороне клиента — сначала «Выпустить конфиг AWG»",
        );
    };
    let config = match crate::awg::entrance_client_config(
        &state,
        &name,
        &client_private,
        crate::users::DEFAULT_AWG_DNS,
        crate::awg::DEFAULT_TUNNEL_ALLOWED_IPS,
        crate::awg::DEFAULT_TUNNEL_KEEPALIVE_SECS,
    ) {
        Ok(config) => config,
        Err(error) => return Reply::text(500, format!("сборка конфига: {error}")),
    };
    // Имя файла — по id: имена пользователей кириллические, в заголовок
    // они идут только в ASCII-виде (без транслитерации и экранирования).
    Reply::text(200, config)
        .with_header(
            "Content-Disposition",
            format!("attachment; filename=\"vpn-chain-awg-{id}.conf\""),
        )
        // файл содержит приватный ключ — не кэшировать (иначе no-store
        // распространяется только на HTML)
        .with_header("Cache-Control", "no-store")
}

/// Основа публичного URL подписки и возможность применить конфиг из панели.
#[derive(Default)]
pub struct UsersCtx {
    /// `None` — кнопка «Применить» не предлагается (`panel serve` без
    /// `--config`): вкладка меняет только состояние.
    pub apply: Option<ApplyDeps>,
    /// Основа URL вида `https://домен/ПРЕФИКС` для показа ссылки подписки.
    pub sub_base: Option<String>,
}

/// Что нужно, чтобы перерендерить и применить конфиг (тот же путь, что CLI).
pub struct ApplyDeps {
    /// `lists.json` для рендера routing.
    pub lists_path: PathBuf,
    /// Целевой xray-конфиг.
    pub config: PathBuf,
    /// Systemd-юнит для рестарта.
    pub unit: String,
    /// Бинарь xray для `xray run -test`.
    pub xray_bin: PathBuf,
    /// Фабрика валидатора (в тестах — mock).
    pub validators: Arc<dyn ValidatorProvider>,
    /// Фабрика рестартера (в тестах — mock).
    pub restarters: Arc<dyn RestarterProvider>,
    /// Раннер системных команд для `awg apply` (в тестах — mock).
    pub runner: Arc<dyn CommandRunner>,
}

/// Сводка состояния для шапки: счётчики из снимка и состояния + неприменённое.
fn rail_counts(shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> html::RailCounts {
    let mut rail = html::RailCounts::default();
    let apply_enabled = ctx.apply.is_some();
    if let Some(snapshot) = shared.snapshot() {
        let status = &snapshot.status;
        rail.live = true;
        rail.snapshot_seen = true;
        rail.xray_reachable = status.xray_reachable;
        rail.xray_uptime_secs = status.xray_uptime_secs;
        rail.snapshot_age_secs = status.snapshot_age_secs;
        rail.sys = status.sys.clone();
        rail.stale_after_secs = status.panel.stale_after_secs;
        rail.conns = snapshot.rows.len();
        rail.online = if status.online.is_empty() {
            // карты сессий нет — считаем устройства по адресам из лога
            let mut hosts: Vec<String> = Vec::new();
            for row in &snapshot.rows {
                let host = crate::panel::accesslog::source_host(&row.from).to_string();
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
            hosts.len()
        } else {
            status.online.len()
        };
        rail.pins = status.pins.len();
        for exit in &status.exits {
            rail.exits_total += 1;
            rail.paths_total += exit.channels.len();
            let alive = exit.channels.iter().filter(|c| c.probed && c.alive).count();
            rail.paths_alive += alive;
            if alive > 0 {
                rail.exits_alive += 1;
            }
        }
    }
    // состояние читаем всегда: учётки, пины и выходы есть и без xray
    if let Ok(state) = crate::cli::load_state(state_path) {
        rail.live = true;
        rail.users = state.users.len();
        rail.users_off = state.users.iter().filter(|user| !user.enabled).count();
        rail.exits_total = rail.exits_total.max(state.exits.len());
        if rail.pins == 0 {
            rail.pins = state.pins.len();
        }
    }
    rail.pending = shared.pending_ops(apply_enabled);
    rail
}

/// Ответ сводки (`GET /frag/rail`): свой фрагмент с собственным опросом,
/// живёт вне `#pane` и потому не зависит от активной вкладки.
fn rail_reply(
    shared: &Shared,
    state_path: &Path,
    ctx: &UsersCtx,
    notes: Vec<(String, bool)>,
) -> Reply {
    let mut rail = rail_counts(shared, state_path, ctx);
    rail.notes.extend(notes);
    let body = html::rail_view(&rail);
    Reply::html(200, html::inject_nonce(&body, shared.nonce()))
}

/// Вкладка «Пользователи»: таблица из состояния + признак неприменённых
/// изменений. Состояние читается на каждый запрос, поэтому правки CLI видны
/// без перезапуска панели.
fn users_reply(
    state_path: &Path,
    shared: &Shared,
    ctx: &UsersCtx,
    notice: Option<html::Notice>,
) -> Reply {
    let apply_enabled = ctx.apply.is_some();
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => {
            let body = html::users_view(
                &[],
                html::UsersPanel {
                    notice: Some(html::Notice {
                        ok: false,
                        text: format!("состояние не читается: {error}"),
                    }),
                    pending: None,
                    journal: Vec::new(),
                    apply_enabled,
                    awg_ready: false,
                },
            );
            return Reply::html(500, html::inject_nonce(&body, shared.nonce()));
        }
    };
    let body = html::users_view(
        &state.users,
        html::UsersPanel {
            notice,
            pending: shared.pending_ops(apply_enabled),
            journal: shared.pending_journal(),
            apply_enabled,
            awg_ready: state.entrance.awg.is_some(),
        },
    );
    Reply::html(200, html::inject_nonce(&body, shared.nonce()))
}

/// Разбор POST-действия вкладки: носитель страницы + поля формы.
fn user_form(body: &str, shared: &Shared) -> Result<UserForm, Reply> {
    let Some(form) = parse_form(body) else {
        return Err(Reply::text(400, "тело запроса не разобрано"));
    };
    let nonce = form.get("nonce").map(String::as_str).unwrap_or("");
    if !shared.check_nonce(nonce) {
        return Err(Reply::text(
            403,
            "носитель страницы не совпал (изменения не применены)",
        ));
    }
    Ok(UserForm(form))
}

/// Поля формы вкладки «Пользователи».
struct UserForm(std::collections::BTreeMap<String, String>);

impl UserForm {
    /// Произвольное поле (пустая строка, если поля нет).
    fn field(&self, key: &str) -> &str {
        self.0.get(key).map(String::as_str).unwrap_or("")
    }

    /// Обязательное поле `user` (имя или id).
    fn user(&self) -> Result<String, String> {
        self.0
            .get("user")
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "не указан пользователь".to_string())
    }
}

/// Общий путь изменяющей операции: candidate → save → (если операция меняет
/// конфиг) отметка «не применено». При любой ошибке состояние остаётся
/// прежним, а вкладка показывает причину.
fn user_mutation(
    body: &str,
    shared: &Shared,
    state_path: &Path,
    ctx: &UsersCtx,
    field: Option<&str>,
    affects_config: bool,
    op: impl FnOnce(&mut State, &UserForm) -> Result<String, String>,
) -> Reply {
    let form = match user_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    // действие из модалки учётки: ответом возвращается тот же диалог (с итогом)
    // плюс обновлённая таблица, а не вся вкладка
    let from_modal = form.field("from") == "modal";
    let needle = if from_modal {
        ["user", "name"]
            .iter()
            .find_map(|key| form.0.get(*key))
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    } else {
        None
    };
    let reject = |note: String, state: Option<&State>| -> Reply {
        if let (true, Some(state)) = (from_modal, state) {
            let user = needle
                .as_deref()
                .and_then(|needle| state.find_user(needle).ok());
            return sheet_reply(state, user, shared, ctx, Some(note), false, false);
        }
        users_reply(
            state_path,
            shared,
            ctx,
            Some(html::Notice {
                ok: false,
                text: note,
            }),
        )
    };
    if let Some(field) = field {
        if form
            .0
            .get(field)
            .map(|value| value.trim().is_empty())
            .unwrap_or(true)
        {
            let note = format!("не заполнено поле «{field}»");
            let state = crate::cli::load_state(state_path).ok();
            return reject(note, state.as_ref());
        }
    }
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let mut candidate = state.clone();
    let text = match op(&mut candidate, &form) {
        Ok(text) => text,
        Err(error) => return reject(format!("состояние не изменено: {error}"), Some(&state)),
    };
    if let Err(error) = crate::cli::save_state(state_path, &candidate) {
        return reject(format!("состояние не записано: {error}"), Some(&state));
    }
    // Токен подписки и имя в xray-конфиге не участвуют: «применить» после них
    // не требуется (email клиента строится по id).
    if affects_config {
        shared.note_user_op();
        // человекочитаемый итог операции — в список неприменённого (m11)
        shared.note_pending(&text);
    }
    shared.mark_dirty();
    if from_modal {
        let user = needle
            .as_deref()
            .and_then(|needle| candidate.find_user(needle).ok());
        return sheet_reply(&candidate, user, shared, ctx, Some(text), true, false);
    }
    users_reply(
        state_path,
        shared,
        ctx,
        Some(html::Notice { ok: true, text }),
    )
}

/// `POST /action/user-add`: имя + опциональный публичный ключ клиента.
fn user_add(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    user_mutation(
        body,
        shared,
        state_path,
        ctx,
        Some("name"),
        true,
        |state, form| {
            let name = form.0.get("name").map(String::as_str).unwrap_or("");
            let public_key = form
                .0
                .get("public_key")
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let issued = crate::users::issue_user(
                state,
                crate::users::UserDraft {
                    name: name.to_string(),
                    awg_public_key: public_key,
                    ..Default::default()
                },
            )
            .map_err(|error| error.to_string())?;
            let user = issued.user.clone();
            state
                .add_user(user.clone())
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "добавлен {}: id {}, адрес {}, Reality uuid {}",
                user.name, user.id, user.awg_address, user.reality_uuid
            ))
        },
    )
}

/// `POST /action/user-rename` — имя, identity не трогаются.
fn user_rename(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    user_mutation(
        body,
        shared,
        state_path,
        ctx,
        Some("name"),
        false,
        |state, form| {
            let needle = form.user()?;
            let name = form.0.get("name").map(String::as_str).unwrap_or("");
            let user = state
                .rename_user(&needle, name)
                .map_err(|error| error.to_string())?;
            Ok(format!(
                "переименован: {} (id {}, ключи те же)",
                user.name, user.id
            ))
        },
    )
}

/// `POST /action/user-enable` / `user-disable`: флаг без смены ключей.
fn user_toggle(
    body: &str,
    shared: &Shared,
    state_path: &Path,
    ctx: &UsersCtx,
    enabled: bool,
) -> Reply {
    user_mutation(
        body,
        shared,
        state_path,
        ctx,
        None,
        true,
        move |state, form| {
            let needle = form.user()?;
            let user = state
                .set_user_enabled(&needle, enabled)
                .map_err(|error| error.to_string())?;
            Ok(if enabled {
                format!(
                    "«{}» включена (id {}): вернётся в живой конфиг после применения, \
                     ключи те же",
                    user.name, user.id
                )
            } else {
                format!(
                    "«{}» отключена (id {}): исчезнет из живого конфига после применения, \
                     Reality UUID и AWG-ключ сохранятся",
                    user.name, user.id
                )
            })
        },
    )
}

/// `POST /action/user-remove`: отзыв учётки (подписка перестаёт работать).
fn user_remove(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    user_mutation(body, shared, state_path, ctx, None, true, |state, form| {
        let needle = form.user()?;
        let removed = state
            .remove_user(&needle)
            .map_err(|error| error.to_string())?;
        Ok(format!(
            "удалён {} (id {}); его ссылка и пир отозваны после применения",
            removed.name, removed.id
        ))
    })
}

/// `POST /action/user-token-reset`: новый токен, старый путь умирает.
fn user_token_reset(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    let form = match user_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let needle = match form.user() {
        Ok(needle) => needle,
        Err(error) => return Reply::text(400, error),
    };
    let mut state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let token = match state.rotate_sub_token(&needle) {
        Ok(token) => token,
        Err(error) => {
            return users_reply(
                state_path,
                shared,
                ctx,
                Some(html::Notice {
                    ok: false,
                    text: format!("токен не изменён: {error}"),
                }),
            )
        }
    };
    if let Err(error) = crate::cli::save_state(state_path, &state) {
        return Reply::text(500, format!("состояние не записано: {error}"));
    }
    let user = match state.find_user(&needle) {
        Ok(user) => user,
        Err(_) => return Reply::text(404, "пользователь не найден"),
    };
    user_action_reply(
        &state,
        Some(user),
        shared,
        ctx,
        form.field("from") == "modal",
        ActionOutcome {
            note: Some(format!("токен выпущен заново: {}…", &token[..8])),
            ok: true,
            sub_text: true,
        },
    )
}

/// Данные модалки учётки: ссылка Reality, параметры AWG-входа, URL и текст
/// подписки. Текст подписки — только сразу после выпуска/ротации токена:
/// именно его отдаёт `GET /sub/<token>`, и оператор видит совпадение без выхода
/// наружу. Приватных ключей здесь нет.
fn sheet_data(
    state: &State,
    user: &crate::state::User,
    ctx: &UsersCtx,
    include_sub_text: bool,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let link = crate::users::reality_link(state, user).ok();
    // Импортируемый конфиг AWG: только если сервер выпускал пару (m11).
    // Просмотр ничего не меняет: conf собирается из сохранённых ключей.
    let awg = user.awg_client_private_key.as_deref().and_then(|private| {
        crate::awg::entrance_client_config(
            state,
            &user.name,
            private,
            crate::users::DEFAULT_AWG_DNS,
            crate::awg::DEFAULT_TUNNEL_ALLOWED_IPS,
            crate::awg::DEFAULT_TUNNEL_KEEPALIVE_SECS,
        )
        .ok()
    });
    let sub_url = user.sub_token.as_deref().map(|token| match &ctx.sub_base {
        Some(base) => format!("{}/{}", base.trim_end_matches('/'), token),
        None => format!("/sub/{token}"),
    });
    let sub_text = if include_sub_text {
        crate::users::subscription_text(state, user).ok()
    } else {
        None
    };
    (link, awg, sub_url, sub_text)
}

/// Ответ модалкой: тело диалога учётки (пустое — диалог закрывается, например
/// после удаления) плюс обновлённый блок таблицы через `hx-swap-oob`, чтобы
/// таблица за диалогом не оставалась устаревшей.
fn sheet_reply(
    state: &State,
    user: Option<&crate::state::User>,
    shared: &Shared,
    ctx: &UsersCtx,
    note: Option<String>,
    ok: bool,
    sub_text: bool,
) -> Reply {
    let panel = html::UsersPanel {
        notice: if user.is_some() {
            None
        } else {
            note.clone().map(|text| html::Notice { ok, text })
        },
        pending: shared.pending_ops(ctx.apply.is_some()),
        journal: shared.pending_journal(),
        apply_enabled: ctx.apply.is_some(),
        awg_ready: state.entrance.awg.is_some(),
    };
    let mut body = String::new();
    if let Some(user) = user {
        let (link, awg, sub_url, sub_text) = sheet_data(state, user, ctx, sub_text);
        body.push_str(&html::user_modal(&html::UserSheet {
            user,
            link: link.as_deref(),
            awg: awg.as_deref(),
            awg_ready: state.entrance.awg.is_some(),
            sub_url: sub_url.as_deref(),
            sub_text: sub_text.as_deref(),
            note: note.as_deref(),
            note_ok: ok,
        }));
    }
    body.push_str(&html::users_block_oob(&state.users, &panel));
    Reply::html(200, html::inject_nonce(&body, shared.nonce()))
}

/// Итог действия над учёткой — чем отвечать (модалка или вкладка).
struct ActionOutcome {
    /// Что показать оператору (успех или причину отказа).
    note: Option<String>,
    /// false — действие отклонено.
    ok: bool,
    /// показать текст подписки (сразу после выпуска/ротации токена)
    sub_text: bool,
}

/// `POST /action/user-awg-issue`: выпустить (или ротировать) серверную пару
/// AWG для учётки — после этого в диалоге доступен импортируемый конфиг и
/// скачивание файлом. Ротация делает прежний конфиг нерабочим, поэтому
/// действие подтверждается в диалоге и помечается как неприменённое.
fn user_awg_issue(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    user_mutation(body, shared, state_path, ctx, None, true, |state, form| {
        let needle = form.user()?;
        let name = state
            .find_user(&needle)
            .map(|user| user.name.clone())
            .map_err(|_| format!("пользователь `{needle}` не найден"))?;
        let (private, public) = crate::awg::generate_awg_keypair().map_err(|e| e.to_string())?;
        state
            .set_user_awg_identity(&name, &public, Some(&private), None)
            .map_err(|e| e.to_string())?;
        Ok(format!(
            "конфиг AWG выпущен: `{name}` — новая пара ключей, прежний конфиг нерабочий"
        ))
    })
}

/// Ответ на действие над учёткой: модалка (если запрос пришёл из неё) или
/// обычная вкладка.
fn user_action_reply(
    state: &State,
    user: Option<&crate::state::User>,
    shared: &Shared,
    ctx: &UsersCtx,
    from_modal: bool,
    outcome: ActionOutcome,
) -> Reply {
    let ActionOutcome { note, ok, sub_text } = outcome;
    if from_modal {
        return sheet_reply(state, user, shared, ctx, note, ok, sub_text);
    }
    let apply_enabled = ctx.apply.is_some();
    let body = html::users_view(
        &state.users,
        html::UsersPanel {
            notice: note.map(|text| html::Notice { ok, text }),
            pending: shared.pending_ops(apply_enabled),
            journal: shared.pending_journal(),
            apply_enabled,
            awg_ready: state.entrance.awg.is_some(),
        },
    );
    Reply::html(200, html::inject_nonce(&body, shared.nonce()))
}

/// `GET /frag/user-new` — тело модалки «новая учётка».
fn user_new_frag(state_path: &Path, shared: &Shared, _ctx: &UsersCtx) -> Reply {
    let awg_ready = match crate::cli::load_state(state_path) {
        Ok(state) => state.entrance.awg.is_some(),
        Err(_) => false,
    };
    let body = html::user_new_sheet(awg_ready);
    Reply::html(200, html::inject_nonce(&body, shared.nonce()))
}

/// `GET /frag/user-edit?user=<имя|id>` — тело модалки существующей учётки.
fn user_edit_frag(query: &str, state_path: &Path, shared: &Shared, ctx: &UsersCtx) -> Reply {
    let form = parse_form(query).unwrap_or_default();
    let needle = match form.get("user").map(|value| value.trim().to_string()) {
        Some(value) if !value.is_empty() => value,
        _ => return Reply::text(400, "не указан пользователь"),
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    match state.find_user(&needle) {
        Ok(user) => sheet_reply(&state, Some(user), shared, ctx, None, true, false),
        Err(_) => Reply::text(404, "пользователь не найден"),
    }
}

/// `POST /action/user-sub`: ленивый выпуск токена + блок параметров.
fn user_sub(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    let form = match user_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    let needle = match form.user() {
        Ok(needle) => needle,
        Err(error) => return Reply::text(400, error),
    };
    let state = match crate::cli::load_state(state_path) {
        Ok(state) => state,
        Err(error) => return Reply::text(500, format!("чтение состояния: {error}")),
    };
    let had_token = match state.find_user(&needle) {
        Ok(user) => user.sub_token.is_some(),
        Err(_) => return Reply::text(404, "пользователь не найден"),
    };
    let mut candidate = state.clone();
    let token = match candidate.ensure_sub_token(&needle) {
        Ok(token) => token,
        Err(error) => {
            return users_reply(
                state_path,
                shared,
                ctx,
                Some(html::Notice {
                    ok: false,
                    text: format!("подписка не выдана: {error}"),
                }),
            )
        }
    };
    // Новый токен — единственная запись состояния; существующий не пересоздаём
    // и признак «не применено» не наращиваем (в конфиге токена нет).
    if !had_token {
        if let Err(error) = crate::cli::save_state(state_path, &candidate) {
            return Reply::text(500, format!("состояние не записано: {error}"));
        }
    }
    let user = match candidate.find_user(&needle) {
        Ok(user) => user,
        Err(_) => return Reply::text(404, "пользователь не найден"),
    };
    let mut note = if had_token {
        None
    } else {
        Some(format!("токен выпущен впервые: {}…", &token[..8]))
    };
    if !user.enabled {
        note = Some("учётка отключена — по этой ссылке подписка отдаст 403".to_string());
    }
    user_action_reply(
        &candidate,
        Some(user),
        shared,
        ctx,
        form.field("from") == "modal",
        ActionOutcome {
            note,
            ok: true,
            sub_text: true,
        },
    )
}

/// `POST /action/users-apply`: рендер → `xray run -test` → замена → рестарт →
/// `awg apply`. Один одновременный запуск, при отказе конфиг остаётся прежним.
fn users_apply(body: &str, shared: &Shared, state_path: &Path, ctx: &UsersCtx) -> Reply {
    let form = match user_form(body, shared) {
        Ok(form) => form,
        Err(reply) => return reply,
    };
    // заявка из сводки (кнопка в шапке): итог возвращаем в сводку, а не во
    // вкладку «Пользователи», которая сейчас может быть закрыта
    let from_rail = form.field("from") == "rail";
    let apply_enabled = ctx.apply.is_some();
    let fail = |text: String| -> Reply {
        if from_rail {
            rail_reply(shared, state_path, ctx, vec![(text.clone(), false)])
        } else {
            users_reply(
                state_path,
                shared,
                ctx,
                Some(html::Notice { ok: false, text }),
            )
        }
    };
    let done = |text: String| -> Reply {
        if from_rail {
            rail_reply(shared, state_path, ctx, vec![(text.clone(), true)])
        } else {
            users_reply(
                state_path,
                shared,
                ctx,
                Some(html::Notice { ok: true, text }),
            )
        }
    };
    let Some(deps) = &ctx.apply else {
        return fail("применение из панели не настроено (panel serve без --config)".to_string());
    };
    if !shared.try_begin_apply() {
        return fail("применение уже выполняется — подожди окончания".to_string());
    }
    let _ = apply_enabled;
    match run_apply(state_path, deps) {
        Ok(text) => {
            shared.end_apply(true);
            done(text)
        }
        Err(error) => {
            shared.end_apply(false);
            fail(format!("конфиг не применён: {error}"))
        }
    }
}

/// Сам цикл применения (отделён от ответа, чтобы тесты гоняли его напрямую).
fn run_apply(state_path: &Path, deps: &ApplyDeps) -> Result<String, String> {
    let state = crate::cli::load_state(state_path).map_err(|error| error.to_string())?;
    let lists = crate::cli::load_lists(Some(&deps.lists_path)).map_err(|e| e.to_string())?;
    let validator = deps.validators.validator(&deps.xray_bin);
    let restarter = deps.restarters.restarter(&deps.unit);
    let outcome = crate::apply::apply(&state, &lists, &deps.config, &*validator, &*restarter)
        .map_err(|error| error.to_string())?;
    // AWG переприменяем только если вход настроен: иначе setconf не нужен.
    if state.entrance.awg.is_some() {
        crate::awg_apply::apply_awg(&state, &*deps.runner)
            .map_err(|error| format!("конфиг применён, но AWG не переприменён: {error}"))?;
    }
    Ok(match outcome {
        crate::apply::ApplyOutcome::Applied => format!(
            "конфиг применён: {} (юнит {} перезапущен, {} — активные сессии сброшены)",
            deps.config.display(),
            deps.unit,
            state.users.len()
        ),
        crate::apply::ApplyOutcome::Unchanged => {
            "конфиг не изменился: он уже соответствует состоянию".to_string()
        }
    })
}

/// Совпадает ли конфиг на диске с рендером состояния (для признака
/// «есть неприменённые изменения» при старте панели).
#[must_use]
pub fn config_matches(rendered: &str, on_disk: &str) -> bool {
    fn normalize(raw: &str) -> Option<serde_json::Value> {
        let value: serde_json::Value = serde_json::from_str(raw).ok()?;
        // Пустые значения `null` и отсутствие поля — одно и то же для xray;
        // сравниваем canonical-деревья без них, чтобы не пугать оператора.
        fn prune(value: &mut serde_json::Value) {
            match value {
                serde_json::Value::Object(map) => {
                    map.retain(|_, item| !matches!(item, serde_json::Value::Null));
                    for item in map.values_mut() {
                        prune(item);
                    }
                }
                serde_json::Value::Array(items) => items.iter_mut().for_each(prune),
                _ => {}
            }
        }
        let mut value = value;
        prune(&mut value);
        Some(value)
    }
    match (normalize(rendered), normalize(on_disk)) {
        (Some(a), Some(b)) => a == b,
        // Не разобрали JSON — считаем, что расхождение есть (покажем баннер).
        _ => false,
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
    ctx: &UsersCtx,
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
        let reply = route_ctx(method, &target, &body, shared, applier, state_path, ctx);
        let header = Header::from_bytes("Content-Type", reply.content_type.as_bytes())
            .ok()
            .unwrap_or_else(|| {
                Header::from_bytes("Content-Type", "text/plain; charset=utf-8").unwrap()
            });
        let mut response = Response::from_string(reply.body)
            .with_status_code(reply.status)
            .with_header(header);
        for (name, value) in &reply.headers {
            if let Ok(extra) = Header::from_bytes(name.as_bytes(), value.as_bytes()) {
                response = response.with_header(extra);
            }
        }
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
    use crate::apply::{ConfigValidator, ServiceRestarter};
    use crate::awg_apply::{CommandOutput, CommandRunner};
    use crate::cli::{RestarterProvider, ValidatorProvider};
    use crate::fallback::write_snapshot;
    use crate::panel::html::sys_pills;
    use crate::panel::status::tests::{snapshot, state, FakeApi};
    use crate::panel::status::{collect, XrayCliApi};
    use std::sync::atomic::AtomicUsize;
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
                awg_client_private_key: None,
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
                awg_client_private_key: None,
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

    /// Mock-валидатор конфига: пишет результат и считает вызовы.
    struct StubValidator {
        ok: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ConfigValidator for StubValidator {
        fn validate(&self, _config_path: &Path) -> Result<(), String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.ok {
                Ok(())
            } else {
                Err("xray отверг конфиг".to_string())
            }
        }
    }

    struct StubValidatorProvider {
        ok: bool,
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl ValidatorProvider for StubValidatorProvider {
        fn validator(&self, _binary: &Path) -> Box<dyn ConfigValidator> {
            Box::new(StubValidator {
                ok: self.ok,
                calls: Arc::clone(&self.calls),
            })
        }
    }

    /// Mock-рестартер: считает рестарты, умеет падать.
    struct StubRestarter {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        fail: bool,
    }

    impl ServiceRestarter for StubRestarter {
        fn restart(&self) -> Result<(), String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                return Err("systemd отказал".to_string());
            }
            Ok(())
        }
    }

    struct StubRestarterProvider {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        fail: bool,
    }

    impl RestarterProvider for StubRestarterProvider {
        fn restarter(&self, _unit: &str) -> Box<dyn ServiceRestarter> {
            Box::new(StubRestarter {
                calls: Arc::clone(&self.calls),
                fail: self.fail,
            })
        }
    }

    /// Mock-раннер системных команд (`awg setconf`, `ip …`): считает запуски.
    #[derive(Default)]
    struct CountingRunner {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CommandRunner for CountingRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<CommandOutput, String> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            // `ip link show awg-in` — интерфейс есть (иначе apply стал бы его поднимать)
            let stdout = if program == "ip" && args.first().copied() == Some("link") {
                "awg-in\n".to_string()
            } else {
                String::new()
            };
            Ok(CommandOutput {
                code: 0,
                stdout,
                stderr: String::new(),
            })
        }

        fn spawn(&self, program: &str, args: &[&str]) -> Result<(), String> {
            self.run(program, args).map(|_| ())
        }

        fn spawn_with_env(&self, _p: &str, _a: &[&str], _e: &[(&str, &str)]) -> Result<(), String> {
            Ok(())
        }
    }

    /// Состояние вкладки «Пользователи»: два пользователя (активный + отключённый),
    /// access-лог во временном каталоге (apply создаёт его сам).
    fn users_state(label: &str) -> (TempState, PathBuf) {
        let dir = std::env::temp_dir().join(format!("vpn-users-{}-{label}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut st = state(label);
        st.panel.fallback_status_path = dir.join("missing-snapshot.json");
        st.panel.access_log.path = dir.join("access.log");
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
        st.users = vec![
            crate::state::User::new(
                1,
                "Алиса",
                "11111111-1111-1111-1111-111111111111",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "10.9.0.2".parse().unwrap(),
            ),
            crate::state::User {
                enabled: false,
                ..crate::state::User::new(
                    2,
                    "<script>x</script>",
                    "22222222-2222-2222-2222-222222222222",
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
                    "10.9.0.3".parse().unwrap(),
                )
            },
        ];
        st.validate().expect("состояние вкладки валидно");
        let path = dir.join("state.json");
        crate::cli::save_state(&path, &st).unwrap();
        (
            TempState {
                path,
                force_path: dir.join("xray.json"),
            },
            dir,
        )
    }

    /// Замок applier с пустым журналом вызовов (для GET-роутов он не используется).
    fn users_applier(path: &Path) -> Mutex<ForceApplier<XrayCliApi<ApiRunner>>> {
        Mutex::new(applier(
            std::rc::Rc::new(std::cell::RefCell::new(Vec::new())),
            path,
        ))
    }

    /// Контекст с настроенным применением (mock-порты вместо xray/systemd/awg).
    fn users_ctx(dir: &Path, validator_ok: bool) -> (UsersCtx, Arc<AtomicUsize>) {
        let lists_path = dir.join("lists.json");
        std::fs::write(&lists_path, "{}").unwrap();
        let restarts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let validates = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ctx = UsersCtx {
            apply: Some(ApplyDeps {
                lists_path,
                config: dir.join("xray.json"),
                unit: "vpn-chain-xray".to_string(),
                xray_bin: PathBuf::from("xray"),
                validators: Arc::new(StubValidatorProvider {
                    ok: validator_ok,
                    calls: Arc::clone(&validates),
                }),
                restarters: Arc::new(StubRestarterProvider {
                    calls: Arc::clone(&restarts),
                    fail: false,
                }),
                runner: Arc::new(CountingRunner::default()),
            }),
            sub_base: Some("https://vpn.example.org:8443/ctl-sub".to_string()),
        };
        (ctx, restarts)
    }

    fn post_users(target: &str, body: &str, shared: &Shared, ctx: &UsersCtx, path: &Path) -> Reply {
        let lock = users_applier(path);
        route_ctx("POST", target, body, shared, &lock, path, ctx)
    }

    #[test]
    fn users_tab_lists_accounts_and_escapes_names() {
        let (temp, dir) = users_state("tab");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let reply = route_ctx(
            "GET",
            "/frag/users",
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
            &ctx,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("Алиса"));
        assert!(reply.body.contains("user-1-reality"));
        assert!(reply.body.contains("10.9.0.3"));
        // имя с HTML не проходит сырым
        assert!(!reply.body.contains("<script>x</script>"));
        assert!(reply.body.contains("&lt;script&gt;"));
        // отключённая учётка помечена, uuid усечён
        assert!(reply.body.contains("отключена"));
        assert!(reply.body.contains("11111111…"));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Сводка состояния (`GET /frag/rail`): счётчики из состояния, отметка о
    /// неприменённом и применение прямо из шапки — ответом приходит сводка.
    /// Диалог учётки: параметры, действия и OOB-обновление таблицы; действия из
    /// диалога возвращают диалог, а удаление оставляет пустое тело (модалка
    /// закрывается).
    #[test]
    fn user_modal_shows_sheet_and_actions_update_it() {
        let (temp, dir) = users_state("sheet");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let lock = users_applier(&temp.path);

        let reply = route_ctx(
            "GET",
            "/frag/user-edit?user=1",
            "",
            &shared,
            &lock,
            &temp.path,
            &ctx,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("id=\"sheet-title\""), "{}", reply.body);
        assert!(reply.body.contains("Отключить доступ"), "{}", reply.body);
        assert!(reply
            .body
            .contains("vless://11111111-1111-1111-1111-111111111111"));
        // таблица за диалогом приходит тем же ответом
        assert!(
            reply.body.contains("hx-swap-oob=\"true\""),
            "нет OOB-обновления таблицы: {}",
            reply.body
        );
        assert!(!reply.body.contains("{nonce}"), "носитель не подставлен");

        let reply = post_users(
            "/action/user-disable",
            &format!("nonce={}&user=1&from=modal", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(reply.body.contains("id=\"sheet-title\""), "{}", reply.body);
        assert!(reply.body.contains("доступ отключён"), "{}", reply.body);
        assert!(reply.body.contains("Включить доступ"), "{}", reply.body);
        assert!(reply.body.contains("hx-swap-oob=\"true\""));
        assert_eq!(shared.pending_ops(true), Some(1));

        // удаление: тело диалога пустое (JS закрывает модалку), таблица обновлена
        let reply = post_users(
            "/action/user-remove",
            &format!("nonce={}&user=1&from=modal", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(!reply.body.contains("sheet-title"), "{}", reply.body);
        assert!(reply.body.contains("hx-swap-oob=\"true\""));
        assert!(reply.body.contains("удалён"), "{}", reply.body);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Диалог «новая учётка» открывается из вкладки и создаёт учётку, не
    /// закрывая диалог: сразу видно параметры.
    #[test]
    fn user_new_sheet_creates_account_and_stays_open() {
        let (temp, dir) = users_state("sheet-new");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let lock = users_applier(&temp.path);

        let reply = route_ctx(
            "GET",
            "/frag/user-new",
            "",
            &shared,
            &lock,
            &temp.path,
            &ctx,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("Новая учётка"), "{}", reply.body);

        let reply = post_users(
            "/action/user-add",
            &format!("nonce={}&name=планшет&from=modal", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(reply.body.contains("id=\"sheet-title\""), "{}", reply.body);
        assert!(reply.body.contains("планшет"), "{}", reply.body);
        assert!(reply.body.contains("hx-swap-oob=\"true\""));
        assert_eq!(
            crate::cli::load_state(&temp.path)
                .unwrap()
                .users
                .iter()
                .filter(|user| user.name == "планшет")
                .count(),
            1
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rail_counts_users_and_applies_from_header() {
        let (temp, dir) = users_state("rail");
        let shared = shared();
        let (ctx, restarts) = users_ctx(&dir, true);
        post_users(
            "/action/user-add",
            &format!("nonce={}&name=Рейл", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );

        let lock = users_applier(&temp.path);
        let reply = route_ctx("GET", "/frag/rail", "", &shared, &lock, &temp.path, &ctx);
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("class=\"rail\""), "{}", reply.body);
        assert!(reply.body.contains("не применено"), "{}", reply.body);
        assert!(reply.body.contains("Применить к входу"), "{}", reply.body);
        assert!(reply.body.contains(shared.nonce()), "носитель подставлен");
        assert!(!reply.body.contains("{nonce}"), "плейсхолдер остался");
        assert!(reply.body.contains("data-n-users="), "{}", reply.body);

        let reply = post_users(
            "/action/users-apply",
            &format!("nonce={}&from=rail", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(
            reply.body.contains("class=\"rail\""),
            "из шапки должен вернуться фрагмент сводки: {}",
            reply.body
        );
        assert!(reply.body.contains("конфиг применён"), "{}", reply.body);
        assert!(reply.body.contains("data-toast="), "итог не уехал в тост");
        assert_eq!(shared.pending_ops(true), Some(0));
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn users_tab_without_apply_shows_readonly_notice() {
        let (temp, dir) = users_state("tab-ro");
        let shared = shared();
        let reply = route(
            "GET",
            "/frag/users",
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
        );
        assert!(reply.body.contains("Применение из панели не настроено"));
        assert!(!reply.body.contains("action/users-apply"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_add_requires_nonce_and_keeps_state() {
        let (temp, dir) = users_state("nonce");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let before = crate::cli::load_state(&temp.path).unwrap().users.len();

        let reply = post_users("/action/user-add", "name=Glob", &shared, &ctx, &temp.path);
        assert_eq!(reply.status, 403);
        assert_eq!(
            crate::cli::load_state(&temp.path).unwrap().users.len(),
            before
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_add_generates_identity_and_marks_pending() {
        let (temp, dir) = users_state("add");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);

        let reply = post_users(
            "/action/user-add",
            &format!("nonce={}&name=Вова", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        let state = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(state.users.len(), 3);
        let added = state.find_user("Вова").expect("добавлен");
        assert_eq!(added.id, 3);
        assert_eq!(added.awg_address.to_string(), "10.9.0.4");
        assert_eq!(added.reality_uuid.len(), 36);
        assert_eq!(added.awg_public_key.len(), 44);
        // приватного ключа клиента в состоянии нет
        let raw = std::fs::read_to_string(&temp.path).unwrap();
        assert!(!raw.contains("PrivateKey"));
        // вкладка показала причину и признак неприменённого
        assert!(reply.body.contains("добавлен Вова"));
        assert!(reply.body.contains("не применено"));
        assert_eq!(shared.pending_ops(true), Some(1));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_add_rejects_duplicate_name_without_state_change() {
        let (temp, dir) = users_state("dup");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let before = std::fs::read_to_string(&temp.path).unwrap();

        let reply = post_users(
            "/action/user-add",
            &format!("nonce={}&name=Алиса", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(reply.body.contains("состояние не изменено"));
        assert!(reply.body.contains("уже существует"));
        assert_eq!(std::fs::read_to_string(&temp.path).unwrap(), before);
        assert_eq!(shared.pending_ops(true), Some(0));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_toggle_keeps_identity_and_remove_revokes_subscription() {
        let (temp, dir) = users_state("toggle");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let before = crate::cli::load_state(&temp.path).unwrap().users[0].clone();

        post_users(
            "/action/user-disable",
            &format!("nonce={}&user=1", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        let disabled = crate::cli::load_state(&temp.path).unwrap().users[0].clone();
        assert!(!disabled.enabled);
        assert_eq!(disabled.reality_uuid, before.reality_uuid);
        assert_eq!(disabled.awg_public_key, before.awg_public_key);

        post_users(
            "/action/user-enable",
            &format!("nonce={}&user=Алиса", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(crate::cli::load_state(&temp.path).unwrap().users[0], before);

        // отзыв: удаление + проверка, что /sub по его токену больше не отдаёт данные
        let token = crate::users::new_sub_token().unwrap();
        let mut st = crate::cli::load_state(&temp.path).unwrap();
        st.users[0].sub_token = Some(token.clone());
        crate::cli::save_state(&temp.path, &st).unwrap();
        assert_eq!(
            route(
                "GET",
                &format!("/sub/{token}"),
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path
            )
            .status,
            200
        );
        post_users(
            "/action/user-remove",
            &format!("nonce={}&user=1", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(crate::cli::load_state(&temp.path).unwrap().users.len(), 1);
        assert_eq!(
            route(
                "GET",
                &format!("/sub/{token}"),
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path
            )
            .status,
            404
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_params_shows_connection_data_without_token_or_secrets() {
        let (temp, dir) = users_state("params");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);

        let reply = route_ctx(
            "GET",
            "/frag/user-edit?user=1",
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
            &ctx,
        );
        assert_eq!(reply.status, 200);
        assert!(reply
            .body
            .contains("vless://11111111-1111-1111-1111-111111111111"));
        assert!(reply.body.contains("flow=xtls-rprx-vision"));
        // серверная пара ещё не выпущена: вместо конфига — предложение выпуска
        assert!(reply.body.contains("Выпустить конфиг AWG"));
        assert!(reply.body.contains("ещё не выпускалась"));
        // ни приватных ключей, ни секрета входа
        let state = crate::cli::load_state(&temp.path).unwrap();
        assert!(!reply.body.contains(&state.entrance.reality.private_key));
        assert!(!reply
            .body
            .contains(&state.entrance.awg.as_ref().unwrap().private_key));
        assert!(!reply.body.contains("PrivateKey"));
        // чтение токена не выпускает
        assert_eq!(state.users[0].sub_token, None);

        assert_eq!(
            route_ctx(
                "GET",
                "/frag/user-edit",
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path,
                &ctx
            )
            .status,
            400
        );
        assert_eq!(
            route_ctx(
                "GET",
                "/frag/user-edit?user=99",
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path,
                &ctx
            )
            .status,
            404
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn user_sub_text_matches_subscription_route_and_token_reset_revokes() {
        let (temp, dir) = users_state("sub");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);

        let reply = post_users(
            "/action/user-sub",
            &format!("nonce={}&user=1&from=modal", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        let state = crate::cli::load_state(&temp.path).unwrap();
        let token = state.users[0].sub_token.clone().expect("токен выпущен");
        assert!(reply.body.contains(&format!("ctl-sub/{token}")));

        // показанный текст == то, что отдаёт GET /sub/<token>
        let served = route(
            "GET",
            &format!("/sub/{token}"),
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
        );
        assert_eq!(served.status, 200);
        let body = html::escape(&served.body);
        assert!(
            reply.body.contains(&body),
            "текст подписки разошёлся с /sub"
        );
        // повторное чтение параметров уже показывает URL (токен есть), но не
        // текст подписки — он выдаётся вместе с выпуском/ротацией
        let again = route_ctx(
            "GET",
            "/frag/user-edit?user=1",
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
            &ctx,
        );
        assert!(again.body.contains(&format!("ctl-sub/{token}")));
        assert!(!again.body.contains("aria-label=\"текст подписки\""));
        assert!(!again.body.contains("Подписка не выпускалась"));

        // выдача токена — не изменение конфига: признак «не применено» не вырос
        assert_eq!(shared.pending_ops(true), Some(0));

        let reply = post_users(
            "/action/user-token-reset",
            &format!("nonce={}&user=1&from=modal", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        let new_token = crate::cli::load_state(&temp.path).unwrap().users[0]
            .sub_token
            .clone()
            .expect("новый токен");
        assert_ne!(new_token, token);
        assert!(reply.body.contains(&new_token));
        assert_eq!(
            route(
                "GET",
                &format!("/sub/{token}"),
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path
            )
            .status,
            404
        );
        assert_eq!(
            route(
                "GET",
                &format!("/sub/{new_token}"),
                "",
                &shared,
                &users_applier(&temp.path),
                &temp.path
            )
            .status,
            200
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn users_apply_writes_config_and_clears_pending() {
        let (temp, dir) = users_state("apply");
        let shared = shared();
        let (ctx, restarts) = users_ctx(&dir, true);
        post_users(
            "/action/user-add",
            &format!("nonce={}&name=Glob", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(shared.pending_ops(true), Some(1));
        assert!(!temp.force_path.exists(), "конфиг до применения не пишется");

        let reply = post_users(
            "/action/users-apply",
            &format!("nonce={}", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(reply.body.contains("конфиг применён"), "{}", reply.body);
        assert!(!reply.body.contains("не применено"));
        assert!(reply.body.contains("Конфиг соответствует состоянию"));
        assert_eq!(shared.pending_ops(true), Some(0));
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 1);
        let written = std::fs::read_to_string(&temp.force_path).unwrap();
        let state = crate::cli::load_state(&temp.path).unwrap();
        assert!(written.contains(&state.users[2].reality_uuid));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn users_apply_failure_keeps_working_config() {
        let (temp, dir) = users_state("apply-fail");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        // конфиг «на диске» — рендер ДО добавления учётки: применение обязано
        // увидеть отличие и позвать валидатор (иначе оно «не изменился» и выход)
        let old = crate::render::render(
            &crate::cli::load_state(&temp.path).unwrap(),
            &crate::render::Lists::default(),
        )
        .unwrap();
        std::fs::write(&temp.force_path, &old).unwrap();
        post_users(
            "/action/user-add",
            &format!("nonce={}&name=Glob", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );

        let (bad_ctx, _) = users_ctx(&dir, false);
        let reply = post_users(
            "/action/users-apply",
            &format!("nonce={}", shared.nonce()),
            &shared,
            &bad_ctx,
            &temp.path,
        );
        assert!(reply.body.contains("конфиг не применён"), "{}", reply.body);
        assert!(
            reply.body.contains("не применено"),
            "признак обязан остаться"
        );
        assert_eq!(std::fs::read_to_string(&temp.force_path).unwrap(), old);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn users_apply_is_single_flight() {
        let (temp, dir) = users_state("apply-busy");
        let shared = shared();
        let (ctx, restarts) = users_ctx(&dir, true);
        assert!(shared.try_begin_apply(), "первый захват проходит");
        let reply = post_users(
            "/action/users-apply",
            &format!("nonce={}", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert!(reply.body.contains("уже выполняется"));
        assert_eq!(restarts.load(std::sync::atomic::Ordering::SeqCst), 0);
        shared.end_apply(true);
        assert_eq!(shared.pending_ops(true), Some(0));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn config_matches_ignores_null_and_formatting() {
        assert!(config_matches(r#"{"a":1,"b":null}"#, "{\n  \"a\": 1\n}"));
        assert!(!config_matches(r#"{"a":1}"#, r#"{"a":2}"#));
        assert!(!config_matches("не json", "{}"));
    }

    #[test]
    fn stub_page_without_snapshot_still_carries_nonce() {
        // Источники недоступны (снимка нет) — вкладка «Пользователи» всё равно
        // должна уметь писать: заглушка несёт носитель страницы.
        let temp = temp_state("stub-nonce");
        let shared = shared();
        let reply = route(
            "GET",
            "/",
            "",
            &shared,
            &users_applier(&temp.path),
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("ещё не прочитаны"));
        assert!(
            reply.body.contains(shared.nonce()),
            "носитель страницы потерян"
        );

        // и POST-действие в этом состоянии проходит
        let dir = temp.path.parent().unwrap();
        let (ctx, _) = users_ctx(dir, true);
        let reply = post_users(
            "/action/user-add",
            &format!("nonce={}&name=Ждун", shared.nonce()),
            &shared,
            &ctx,
            &temp.path,
        );
        assert_eq!(reply.status, 200);
        std::fs::remove_dir_all(dir).ok();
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

    /// Конфиг AWG (m11): без выпущенной пары GET /awg-conf — 409; действие
    /// «Выпустить конфиг AWG» ротирует пару, пишет приватник в state, журнал и
    /// баннер с пунктом; после этого GET отдаёт файл без изменения состояния;
    /// применение очищает журнал. Неверный nonce — 403, чужой user — 404.
    #[test]
    fn awg_conf_issue_then_stable_download_and_journal() {
        let (temp, dir) = users_state("conf");
        let shared = shared();
        let (ctx, _) = users_ctx(&dir, true);
        let lock = users_applier(&temp.path);
        let route = |method: &str, target: &str, body: &str| {
            route_ctx(method, target, body, &shared, &lock, &temp.path, &ctx)
        };

        // приватника в состоянии нет — файл не отдаётся, состояние цело
        let reply = route(
            "GET",
            &format!("/awg-conf?user=1&nonce={}", shared.nonce()),
            "",
        );
        assert_eq!(reply.status, 409);
        let before = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(before.users[0].awg_client_private_key, None);

        // модалка до выпуска: вместо конфига — объяснение и кнопка выпуска
        let reply = route("GET", "/frag/user-edit?user=1", "");
        assert!(reply.body.contains("Выпустить конфиг AWG"));
        assert!(!reply.body.contains("awg-conf?user=1"));

        // выпуск: новая пара, приватник в state, пункт журнала, «не применено»
        let reply = route(
            "POST",
            "/action/user-awg-issue",
            &format!("nonce={}&user=1&from=modal", shared.nonce()),
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains("конфиг AWG выпущен"), "{}", &reply.body);
        let after = crate::cli::load_state(&temp.path).unwrap();
        let private = after.users[0]
            .awg_client_private_key
            .clone()
            .expect("приватник сохранён");
        assert_eq!(
            crate::awg::x25519_public(&private).unwrap(),
            after.users[0].awg_public_key
        );
        assert_ne!(
            after.users[0].awg_public_key,
            before.users[0].awg_public_key
        );
        assert_eq!(shared.pending_ops(true), Some(1));
        let journal = shared.pending_journal();
        assert_eq!(journal.len(), 1);
        assert!(journal[0].contains("конфиг AWG выпущен"));
        // модалка теперь показывает импортируемый конфиг и ссылку на файл
        let reply = route("GET", "/frag/user-edit?user=1", "");
        assert!(reply.body.contains("[Interface]"), "{}", &reply.body);
        assert!(reply.body.contains("PrivateKey = "));
        assert!(reply.body.contains("Скачать конфиг AWG"));
        assert!(reply.body.contains("awg-conf?user=1&amp;nonce="));

        // скачивание — тот же конфиг и никаких изменений состояния
        let reply = route(
            "GET",
            &format!("/awg-conf?user=1&nonce={}", shared.nonce()),
            "",
        );
        assert_eq!(reply.status, 200);
        assert!(reply.body.contains(&format!("PrivateKey = {private}")));
        let joined = reply
            .headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            joined.contains("Content-Disposition: attachment"),
            "{joined}"
        );
        assert!(joined.contains("vpn-chain-awg-1.conf"), "{joined}");
        assert!(joined.contains("Cache-Control: no-store"), "{joined}");
        let still = crate::cli::load_state(&temp.path).unwrap();
        assert_eq!(still, after);
        assert_eq!(shared.pending_ops(true), Some(1));

        // неверный nonce и несуществующий пользователь — без side effects
        let reply = route("GET", "/awg-conf?user=1&nonce=wrong", "");
        assert_eq!(reply.status, 403);
        let reply = route(
            "GET",
            &format!("/awg-conf?user=999&nonce={}", shared.nonce()),
            "",
        );
        assert_eq!(reply.status, 404);
        assert_eq!(crate::cli::load_state(&temp.path).unwrap(), after);

        // баннер списка показывается на вкладке
        let reply = route("GET", "/frag/users", "");
        assert!(reply.body.contains("pending-list"), "{}", &reply.body);
        assert!(reply.body.contains("конфиг AWG выпущен"));

        // успешное применение очищает журнал и счётчик
        let reply = route(
            "POST",
            "/action/users-apply",
            &format!("nonce={}", shared.nonce()),
        );
        assert_eq!(reply.status, 200);
        assert_eq!(shared.pending_ops(true), Some(0));
        assert!(shared.pending_journal().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Ресурсы: разбор /proc-фикстур и чипы в сводке; без данных — пусто.
    #[test]
    fn sys_chips_render_from_proc_fixtures() {
        let meminfo = "MemTotal:         376 kB placeholder\n\
MemTotal:        374856 kB\nMemAvailable:     120000 kB\n\
SwapTotal:       1048576 kB\nSwapFree:           500000 kB\n";
        let (total, avail, swap_total_kb, swap_free_kb) =
            crate::panel::status::parse_meminfo(meminfo).unwrap();
        assert_eq!(
            (total, avail, swap_total_kb, swap_free_kb),
            (374856, 120000, 1048576, 500000)
        );
        assert_eq!(
            crate::panel::status::parse_loadavg("0.85 0.70 0.65 1/120 4321").unwrap(),
            [850, 700, 650]
        );
        assert_eq!(
            crate::panel::status::count_cores("processor\t: 0\nprocessor\t: 1\nmodel\t: x\n"),
            2
        );
        let sys = crate::panel::status::SysInfo {
            mem_total_kb: total,
            mem_avail_kb: avail,
            swap_total_kb,
            swap_free_kb,
            load_milli: [850, 700, 650],
            cores: 2,
        };
        let pills = sys_pills(Some(&sys));
        assert!(pills.contains("RAM 249 МБ/366 МБ"), "{pills}");
        assert!(pills.contains("CPU 0.42"), "{pills}");
        // swap заполнен на ~52% — предупреждающий стиль у swap-чипа
        assert!(pills.contains("swap 536 МБ/1.0 ГБ"), "{pills}");
        assert!(pills.contains("pill warn"), "{pills}");
        assert!(pills.contains("loadavg 0.85/0.7/0.65 · ядер 2"), "{pills}");
        // мало памяти и тяжёлая нагрузка — предупреждаются и RAM, и CPU
        let tight = crate::panel::status::SysInfo {
            mem_avail_kb: 30_000,
            load_milli: [2500, 100, 100],
            ..sys.clone()
        };
        let pills = sys_pills(Some(&tight));
        assert!(pills.matches("pill warn").count() >= 3, "{pills}");
        // нет данных — нет чипов (не Linux / не разобралось)
        assert_eq!(sys_pills(None), "");
        assert!(crate::panel::status::parse_meminfo("Bogus: 1 kB").is_none());
    }
}
