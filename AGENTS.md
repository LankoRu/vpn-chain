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

План (создаётся через OpenSpec apply):
- `Cargo.toml` + `src/` — единый бинарь `vpn-chain` (Rust): state, парсеры
  vless:// и AWG-conf, рендер xray.json, списки, AWG apply/release, CLI,
  recover-демон, provision (подкоманды).
- `install.sh` — установщик RU VPS (curl|bash, флаги, идемпотентный): качает
  prebuilt `vpn-chain` из Releases + xray/amneziawg-бинари, ставит юниты.
- `config/*.tpl` — systemd-юниты (xray, awg@, lists timer, recover), nginx-заглушка.
- `.github/workflows/ci.yml` — fmt/clippy/test + static musl-бинари (amd64/arm64)
  + auto-release (паттерн vps-admin: push main → тег v0.1.x → Release + sha256).
- `tests/` — интеграционные тесты + фикстуры; `xray run -test` на рендерах.

## Конвенции кода

- **Rust** (edition 2021), один статический бинарь `vpn-chain` (musl):
  clap (CLI), serde/serde_json (state/xray/API), ureq+rustls (HTTP),
  x25519-dalek+base64 (Reality-ключи), ipnet (CIDR), anyhow/thiserror.
  SSH — системный `ssh` через std::process::Command (без SSH-крейтов).
  Без tokio: потоки std для проб/демона. `cargo fmt` + `clippy -D warnings`.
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
4. AWG-инбаунд выхода: обфускация общая (не ротировать), пир — независим.
   Конфиг 3.1 из панели — байт-в-байт; Address/DNS/MTU в setconf не передаются.
5. 3x-ui API: Bearer-токен + браузерный User-Agent (дефолтный UA HTTP-клиентов
   режется).
6. SNI-карта выхода управляется маркерными блоками vpn-chain; при затирании
   (например, перегенерации) — ре-ассерт, `nginx -t` перед reload.
7. Заморозка/TSPU: >3 рукопожатий к одному SNI за секунды → блок ~2 мин;
   ротации только с backoff, никогда не ротировать живой выход.

## Текущее состояние (2026-11-28)

- Инфраструктура OpenSpec готова (init, скиллы, doctor ok); git `main`,
  origin настроен; локальный тулчейн rustc/cargo 1.100.1.
- Исследование и согласование завершены; **реализация не начата**.
- Первый шаг по команде: `/openspec-propose` — оформить решение v2 из памяти
  в change (proposal/specs/design/tasks), затем apply по вехам todo.