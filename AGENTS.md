# AGENTS.md — vpn-chain

Инструкции для агентов по этому репозиторию. Проект — **сервис-прокси на русском
VPS**: RU-сайты напрямую, заблокированные — через N зарубежных выходов с
перебором протоколов (VLESS+Reality / VLESS+XHTTP / AmneziaWG 3.1), строгие пины
сайтов на выход. Полное согласованное решение — в памяти агента (daily
2026-11-28, «решение v2»), оформляется в артефакты OpenSpec. В `openspec/config.yaml`
(context) — только фон и ограничения, дизайн туда не дублировать.

## Главное правило: spec-first через OpenSpec

Репозиторий работает по OpenSpec (CLI `openspec`, скиллы в `~/.agents/skills/`).

1. **Любая работа над кодом начинается с change**: `/openspec-propose` (или
   explore → new → continue). Артефакты: proposal → specs (delta) → design →
   tasks. Planning boundary: propose создаёт ТОЛЬКО план, код не трогает.
2. **Реализация — только по явной команде пользователя** через
   `/openspec-apply-change` (задачи из `tasks.md`). Без команды — не писать код.
3. Перед архивом — `/openspec-verify-change`; архив (`/openspec-archive-change`)
   обновляет `openspec/specs/` — после архива specs = источник правды о поведении.
4. Артефакты — на русском (структурные заголовки и SHALL/MUST — по-английски).
5. Не плодить параллельные планы: todo агента отражает вехи M1–M8 + CI/CD,
   детали — в change OpenSpec.
6. **Push в origin — только по явной команде пользователя** (как и деплой).

## Жёсткие ограничения (не обходить)

- **Серверы не трогать без явной команды**: зарубежные VPS и русский VPS —
  никаких изменений, деплоя, провижининга. Адреса и реквизиты — только в
  gitignored `servers/` и локальной памяти агента, в tracked-файлах не упоминать.
  `provision` и recover пишутся и тестируются на моках, но НЕ запускаются
  против реальных серверов до команды.
- **vps-admin не используется** — провижининг/ротация только через 3x-ui API
  (Bearer + браузерный UA) и nginx.
- **Никакого LLM-агента на VPS** — автомат recover детерминированный.
- **ЗАПРЕЩЕНО коммитить адреса и секреты серверов.** IP-адреса, хостнеймы,
  домены, SSH-реквизиты, ключи, токены, пароли — НИКОГДА не записывать в
  tracked-файлы репо: AGENTS.md, README, openspec/ (включая proposal/specs/
  design/tasks), код, шаблоны конфигов, commit messages. Репозиторий может
  утечь или стать публичным — адреса инфраструктуры в нём недопустимы.
  Правильные места: gitignored `servers/` (инвентарь, отчёты провижининга),
  `/etc/vpn-chain` (600) на сервере, локальная память агента. В тексте —
  только обобщённые роли («выход SE», «русский VPS»). Перед коммитом проверять
  дифф на IP/секреты; при утечке — немедленно переписать историю
  (amend/rebase + reflog expire + gc --prune=now) и доложить пользователю.
- **Xray pinned v26.11.9** (совпадение с версией выхода обязательно для XHTTP).
- Наружу RU VPS: 22/tcp + 443/tcp (Reality) + 443/udp (AWG-вход). На выходах новых портов не открывать.

## Развёртывание нового зарубежного VPS

1. Автоматизация — `scripts/deploy-exit.sh` (шаги 0–6, идемпотентен),
   смысл шагов и ручной верификации — [`docs/exit-deploy.md`](docs/exit-deploy.md).
   Стек выхода: nginx со stream-маршрутизацией по TLS SNI, 3x-ui с Xray
   v26.11.9, при необходимости AmneziaWG 3.1 и telemt для Telegram WEB.
   Панель 3x-ui и служебные порты слушают только loopback; управление —
   через SSH и 3x-ui API. `vps-admin` не устанавливать.
2. Подтвердить отпечаток SSH через консоль провайдера, добавить публичный
   ключ и проверить повторный вход по ключу. Инвентарь и результаты хранить
   только в gitignored `servers/`. Проверить DNS, занятые порты и версию ОС.
3. Сверить сетевые требования: nginx принимает TLS на `443/tcp`, AWG
   при необходимости использует `443/udp`, HTTP-01 требует доступного
   `80/tcp` на время выпуска и обновления сертификата. Если нужный порт ещё
   не разрешён, сначала согласовать исключение из правила выше или выбрать
   схему без открытия порта. Не включать AWG без необходимости.
4. Регистрация на RU (`exit add`+render+проба, recover.json, ключ управления)
   — stage 7 того же скрипта (`--ru-host root@RU --exit-name <имя>`).
5. Настроить nginx stream: SNI путей VPN направлять на loopback-инбаунды
   Xray, SNI Telegram WEB — на HTTPS-vhost nginx. При включённом PROXY v1
   каждый stream-апстрим должен его принимать. HTTPS-vhost Telegram WEB
   передаёт HTTP на loopback-listener telemt без PROXY; для WEB включить HTTP/2.
   Для домена выхода выпустить TLS-сертификат и настроить его обновление.
   Проверить Xray pinned v26.11.9, TLS, `nginx -t`, `telemt healthcheck` и
   живой конфиг Xray после провижининга. Проверить новый выход **с RU VPS**
   отдельным запросом через этот выход, а не только по открытию порта.
6. Для Telegram WEB адрес в клиенте остаётся доменом RU VPS. Проверить
   новый бэкенд с TLS SNI выхода и HTTP `Host` входа по
   [`docs/telegram-web-proxy.md`](docs/telegram-web-proxy.md). До переключения
   сохранить конфиги RU и оставить SE в работе. После переключения проверить
   новые соединения через выход и обмен сообщениями в Telegram; при сбое
   вернуть прежний маршрут. Не менять существующие пины без команды.

## Структура репозитория

Репозиторий: `github.com/LankoRu/vpn-chain` (remote origin настроен, push по команде).

Уже есть:
- `openspec/` — config.yaml (фон + ограничения + правила артефактов), specs/,
  changes/; CLI `openspec` установлен (standalone, `~/.local/bin`), скиллы для pi
  в `~/.agents/skills/` (подхватываются при старте сессии).
- `AGENTS.md`, `README.md`, `.gitignore`; git-ветка `main`.
- `servers/` — инвентарь и отчёты провижининга с секретами, **gitignored**.
- `Cargo.toml` + `src/` (M1–M7, M6.5): state, парсеры vless:// и AWG-conf,
  рендер xray.json, списки, AWG apply/release, fallback, recover, provision,
  apply, CLI.
- `src/panel/` (M9) — управляющая панель входа: `accesslog.rs` (парсер/тейлер
  access-лога), `status.rs` (снимок: state + снимок перебора + `xray api`),
  `server.rs` (routes + force + сводка `GET /frag/rail`), `html.rs`
  (htmx-фрагменты, каркас страницы и её инлайн-JS), `mod.rs` (serve,
  планировщик обновления). Статика — `assets/htmx.min.js`, `assets/panel.css`
  (`include_str!`); дизайн-система пульта (токены, состояния, dialog, фильтр) —
  в `assets/panel.css`, внешних ресурсов панель не тянет.
- `src/users.rs` (M5) — пользователи RU-входа: операции над state
  (`add_user`/`remove_user`/`rename_user`/`set_user_enabled`, токены подписки),
  генерация identity (UUID, AWG-пара, свободный IP подсети), сборка
  Reality-ссылки и текста подписки; роут панели `GET /sub/<token>`.
  Накопительного учёта трафика нет (решение 2026-12-29).
- `config/*.tpl` — systemd-юниты (awg@, fallback, lists timer, recover, panel),
  `nginx-panel-location.conf.tpl` (фрагмент доступа к панели),
  `nginx-sub-location.conf.tpl` (наружная выдача подписок M5: проксирует ровно
  `/sub/<32 hex>` на loopback-панель, без auth_basic).
- `.github/workflows/ci.yml` — fmt/clippy/test + musl-бинари + auto-release.
- `tests/` — интеграционные тесты и фикстуры (в т.ч. `access.log`,
  `access-synthetic.log` — реальные строки xray v26.11.9).

План (создаётся через OpenSpec apply):
- `install.sh` — установщик RU VPS (curl|bash, флаги, идемпотентный): качает
  prebuilt `vpn-chain` из Releases + xray/amneziawg-бинари, ставит юниты (M4).

## Конвенции кода

- **Rust** (edition 2021), один статический бинарь `vpn-chain` (musl):
  clap (CLI), serde/serde_json (state/xray/API), ureq+rustls (HTTP),
  x25519-dalek+base64 (Reality-ключи), ipnet (CIDR), anyhow/thiserror,
  tiny_http (HTTP-сервер панели, thread-per-connection).
  SSH — системный `ssh` через std::process::Command (без SSH-крейтов).
  Без tokio: потоки std для проб/демона/панели. `cargo fmt` + `clippy -D warnings`.
- Панель: никаких активных проб и внешнего доступа (см. `docs/panel.md`);
  все внешние строки (лог, ответы API) экранируются при выводе.
- Серверные компоненты — бинари: `vpn-chain` и `amneziawg-go` из Releases
  (CI собирает оба, pinned-теги; fallback — сборка amneziawg-go на сервере),
  Xray pinned v26.11.9, amneziawg-tools (prebuilt/сборка). Компиляторы на
  сервере не нужны (кроме fallback-сборки).
- Тесты на каждую веху: cargo test (юнит) + xray run -test (интеграция);
  применение конфига атомарное: рендер → temp → `xray -test` → замена → рестарт.
- Установщик идемпотентный; повторный запуск = обновление, state сохраняется.
- Списки: валидация + пороги, при сбое загрузки остаются старые.
- Комментарии и документация — на русском.

## Грабли (проверено исследованием — не наступать)

1. GET-проба observatory дочитывает тело → 64КБ ловит заморозку после ~16КБ;
   HEAD/generate_204 заморозку НЕ видит.
2. nginx stream-роутер выхода шлёт PROXY v1 во ВСЕ апстримы → chain-инбаунды
   обязаны принимать: reality — `tcpSettings.acceptProxyProtocol`, xhttp —
   `sockopt.acceptProxyProtocol`.
3. itdoginfo: `inside` = заблокированные (→ туннель), `outside` = RU-сервисы с
   геоблоком (→ DIRECT). Не перепутать.
4. tproxy-инбаунд (`awg-tproxy`, порт 12345) рендерится **только** при
   настроенном `entrance.awg`: без него это публичный dokodemo-door без
   аутентификации. И **ufw режет tproxy-трафик**: цепочка `ufw-not-local`
   дропает пакеты с не-локальным `daddr` (а TPROXY сохраняет исходное
   назначение), поэтому нужно правило в `/etc/ufw/before.rules` ДО прыжка на
   `ufw-not-local`: `-A ufw-before-input -i awg-in -m mark --mark 0x1 -j
   ACCEPT`. `ufw allow from <подсеть>` не помогает — `ufw-user-input` идёт
   позже; собственный `meta mark 1 accept` в нашей nft-цепочке тоже — на том же
   priority `filter` ufw зарегистрирован раньше, а DROP прекращает обход.
5. AWG-инбаунд выхода: обфускация общая (не ротировать), пир — независим.
   Конфиг 3.1 из панели — байт-в-байт; Address/DNS/MTU в setconf не передаются.
6. 3x-ui API: Bearer-токен + браузерный User-Agent (дефолтный UA HTTP-клиентов
   режется).
7. SNI-карта выхода управляется маркерными блоками vpn-chain; при затирании
   (например, перегенерации) — ре-ассерт, `nginx -t` перед reload.
8. Заморозка/TSPU: >3 рукопожатий к одному SNI за секунды → блок ~2 мин;
   ротации только с backoff, никогда не ротировать живой выход.
9. `xray api`: флаги (`--server`, `-t`, `-json`) идут **до** позиционных
   аргументов — иначе Go-парсер их игнорит и dial уходит на 127.0.0.1:8080.
   Команды observatory в v26.11.9 нет: burstObservatory из CLI не читается,
   статус проб — только из снимка `vpn-chain fallback`.
10. `xray api adrules` без `-append` заменяет routing и балансировщики целиком
    (нужен весь `routing` из рендера, иначе «balancer not found»); на ~33
    правилах идёт ~3.4 с — с `-t 3` клиент ловит DeadlineExceeded, хотя xray
    уже применил правила (расхождение state/routing), поэтому `-t 20`.
11. Ключи Reality: `xray x25519` (v26.11.9) печатает приватный ключ и pbk в
    **base64url без выравнивания** (43 символа, `-`/`_` вместо `+`/`/`). Парсинг
    обязан принимать обе формы (url-safe и каноничный base64, с `=` и без), а
    наружу — ссылка подписки и конфиг клиента — отдавать url-safe и без `=`:
    иначе клиент падает на `Failed to build REALITY config: invalid "password"`.
    В клиентском конфиге xray v26.x поле публичного ключа Reality называется
    `password` (не `publicKey`); проверка формата — `xray run -test` на конфиге
    клиента с `password` из ссылки (ловится только им, юнит-тесты — нет).
    Ключи AmneziaWG — наоборот, каноничные 44 символа с `=`.
12. Access-лог xray: одна строка на соединение, дата в формате Go
   (`2026/12/29 14:12:58.187781`, слэши), время локальное без зоны; поле
   источника бывает и `1.2.3.4:51234`, и `tcp:1.2.3.4:51234`; detour — `->`,
   `>>`, `==>` или тег без inbound; `xray api …` тоже пишет строку `[api -> api]`.
   `log.access` не зависит от `loglevel`; файл создаётся 0600; без каталога
   логов xray НЕ стартует; `xray api restartlogger` пересоздаёт файл без
   рестарта процесса (ротация).

## Текущее состояние (2027-01-01)

- Инфраструктура OpenSpec готова (init, скиллы, doctor ok); git `main`,
  origin настроен; локальный тулчейн rustc/cargo 1.100.1, xray v26.11.9 в
  `.tmp/xray/xray` (для `xray run -test` и живых проверок форматов).
- Реализованы вехи M1–M3, M5–M7 (часть), M6.5, CI (архивированы в specs/);
  активные changes: m4-installer и m8-finalize (оба 0% реализации).
- M5 (пользователи + персональные подписки) реализована и развёрнута на
  русском VPS (2027-01-01): `user …` поверх state, отключение без смены ключей,
  `/sub/<token>` роутом панели + nginx-снаппет (`config/nginx-sub-location.conf.tpl`,
  секретный префикс в `/etc/vpn-chain/sub.env`). Накопительный учёт трафика
  снят с объёма по решению пользователя. Change `m5-users-stats` заархивирован
  → specs `users-traffic`.
- Панель: вкладка «Пользователи» — список, add/rename/enable/disable/remove,
  выдача vless-ссылки и параметров AWG, URL и текст подписки, кнопка
  «Применить к входу» (render → xray -test → замена → рестарт юнита → awg
  apply). Развёрнута на русском VPS: юнит `vpn-chain-panel` дополнен
  `--config/--unit/--lists/--sub-base`. Change `m9-panel-users` заархивирован
  → specs `control-panel`.
- M9 (панель) реализована и развёрнута на русском VPS: вкладки «Выходы»,
  «Пины» (закрепить / сменить выход / снять — живьём через `xray api adrules`),
  «Пользователи», «Подключения», «Онлайн»; `panel serve|snapshot`, `exit force`.
  Change `m10-panel-ui` (переоформление в диспетчерский пульт: сводка состояния
  с полосой «не применено», счётчики вкладок, копирование значений, диалог
  подтверждения вместо `confirm()`, фильтр соединений, клавиатура и
  `prefers-reduced-motion`) реализован и принят скриншотами — на русском VPS
  развёрнут на русском VPS (2027-01-01, бинарь 8a88a5ce…), проверен снаружи
  через nginx+auth и в браузере.
- AWG-вход **развёрнут на русском VPS** (2026-12-29): юнит
  `vpn-chain-awg@awg-in.service` enabled, 443/udp открыт, правило mark 0x1 в
  `/etc/ufw/before.rules`, `awg-in` поднят, клиентские конфиги —
  `/etc/vpn-chain/clients/` (0600). Проверено пробником с другого сервера:
  handshake, DNS, RU-direct, пин на выход, блок QUIC — всё сходится (runbook и
  таблица результатов в `docs/awg.md`).
- AWG-клиент: `awg client <user>` выпускает клиентский конфиг AmneziaWG 3.1 (пара
  генерируется на сервере, либо `--public-key` от клиента) и меняет AWG-identity
  в состоянии. Сам вход на русском VPS не развёрнут: нет юнита
  `vpn-chain-awg@awg-in`, 443/udp закрыт. Развёртывание — по runbook
  `docs/awg.md`, только по явной команде.