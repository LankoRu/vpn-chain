# Design

## Context

State уже содержит `users: [{id, name, reality_uuid, awg_public_key,
awg_address}]` и валидацию уникальности id/имён/UUID/ключей/IP (M1/M3), рендер
строит Reality-клиентов из users с `email = user-<id>-reality` и включает
`statsUserOnline`, `awg apply` пересобирает пиров входа, `awg client` выпускает
клиентский конфиг AmneziaWG 3.1. Чего нет: операций управления пользователями
в CLI, флага включения, персональных подписок.

Накопительный учёт трафика из дизайна исключён (решение пользователя):
источник «кто сейчас на входе» — панель M9 (access-лог + `xray api`),
история расхода не хранится.

## Goals / Non-Goals

**Goals:** мульти-пользователи RU-входа (Reality + AWG) из CLI, отзыв и
временное отключение без смены ключей, персональные подписки; без ломки
существующего state и рабочего входа.

**Non-Goals:** учёт/хранение трафика, квоты и лимиты, веб-UI/бот для
управления юзерами, несколько identity на пользователя (устройство =
пользователь), установщик, recover, изменения в выходах.

## Decisions

### D1. Модель данных — только state.json

Пользователи живут в `state.users`; SQLite/`users.db` нет вовсе. `User`
получает два новых поля со значениями по умолчанию (обратная совместимость):

```rust
pub struct User {
    pub id: u64,               // стабильный, не меняется при rename
    pub name: String,
    pub reality_uuid: String,  // identity на Reality-входе
    pub awg_public_key: String,// identity на AWG-входе
    pub awg_address: IpAddr,
    #[serde(default = "default_true")]
    pub enabled: bool,         // false → отсутствует в живом конфиге
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_token: Option<String>, // 32 hex, путь /sub/<token>
}
```

`enabled` — «выключено, но ключи целы»: пользователь исчезает из клиентов
Reality и из пиров AWG, при обратном включении те же identity возвращаются
(в отличие от `awg client`, который identity ротирует). `sub_token`
генерируется лениво (при первом выпуске подписки) и меняется только явно
(`token-reset`). Валидация: токен — 32 hex, уникальный.

### D2. Генерация identity (`user add`)

* `id` — `max(users.id) + 1`, начиная с 1 (стабильный ярлык email в конфиге).
* Reality UUID — `/proc/sys/kernel/random/uuid` (тот же источник, что
  `recover::uuid_simple`); при недоступности файла (macOS/тесты) — fallback:
  16 байт из `getrandom` в формат 8-4-4-4-12 с битами version 4 / variant 1.
* AWG-пара — `crate::awg::generate_awg_keypair()`; **приватный ключ клиента в
  state не кладётся** (как в `awg client`): сгенерированная пара отдаётся
  наружу (`--awg-out`/stdout) и забывается.
* `awg_address` — первый свободный адрес подсети `entrance.awg.subnet`,
  начиная с network+2 (network+1 — интерфейс входа, см. `entrance_address`),
  пропуская адреса занятых пользователей; при исчерпании — понятная ошибка.
* Операции — «клон → mutation → `validate()` → замена», как `add_exit`: при
  ошибке состояние не меняется.

### D3. CLI `user`

`vpn-chain user <подкоманда>`, состояние — общий флаг `--state`:

* `add <name> [--reality-uuid U] [--public-key K] [--config P --unit U --xray B --lists L]`
  — добавить; с `--config` дополнительно перерендерить конфиг (валидация
  `xray run -test` → атомарная замена → рестарт юнита) и `apply_awg` (setconf
  пира). Без `--config` — только state + подсказка следующего шага (это же
  поведение нужно тестам и dry-run).
* `remove <name|id>` — убрать из state (+ при `--config` перерендер и
  `apply_awg`); подписка Отзывается сама — токена в state нет.
* `list` — `id  name  enabled  awg_address  reality_uuid  awg_public_key`.
* `show <name|id>` — JSON пользователя + Reality-ссылка + наличие подписки.
* `rename <name|id> <new>` — меняет имя, identity не трогает.
* `enable <name|id>` / `disable <name|id>` — флаг + перерендер/`apply_awg`.
* `sub <name|id> [--url-base B]` — выдать токен (если нет) и напечатать
  подписку и URL (см. D4).
* `token-reset <name|id>` — новый токен; старый перестаёт работать.

Ошибки/идемпотентность: повторный `add` с тем же именем — «уже существует»;
`remove` несуществующего — ошибка, а не тихий no-op. Операции с `--config`
трогают живой вход и перезапускают xray (короткий обрыв активных сессий) —
только по команде на сервере.

### D4. Персональные подписки — динамический роут панели

Раздаёт тот же процесс, что и панель (`vpn-chain panel serve`, слушает только
loopback), наружу выставляет nginx. Никаких файлов на диске: отзыв мгновенный
(нет пользователя/токена — 404), приватные ключи не оседают в каталоге nginx.

* `GET /sub/<token>` в `panel::server::route()` — чистая функция, легко
  тестируется. Ответ `text/plain; charset=utf-8`:
  1. `vless://<uuid>@<domain>:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=<domain>&fp=chrome&pbk=<K>&sid=<sid>&type=tcp#<имя>`
     — `pbk` = `x25519_public(entrance.reality.private_key)` (та же функция,
     что для AWG-ключей), `sid` — первый непустой shortId (пустой shortId
     допустим, тогда параметра `sid` нет);
  2. блок параметров AWG-входа через `entrance_client_params` — режим «ключи
     на стороне клиента»; приватный ключ сервера не отдаётся;
  3. сноска: готовый конфиг AmneziaWG с ключами на сервере — `vpn-chain awg
     client <имя>` (это ротирует identity).
* Отключённый пользователь — 403 с текстом «учётка отключена».
* Токен — 32 hex из `getrandom`, генерируется лениво при первом выпуске,
  меняется `user token-reset`.
* `config/nginx-sub-location.conf.tpl` — префиксная `location /SUB_PREFIX/ {
  return 404; }` плюс `location ~ ^/SUB_PREFIX/(?<sub_token>[0-9a-f]{32})$` с
  `proxy_pass http://127.0.0.1:8787/sub/$sub_token` БЕЗ `auth_basic` (токен сам
  по себе секрет), с `limit_req` и `access_log off`. Проксируется ровно один
  роут: прочие пути панели (`/frag/*`, `/healthz`) наружу не выглядят, а
  нормализация URI отсекает `..`-эскейп. Публичный URL —
  `https://<домен>:8443/SUB_PREFIX/<token>`; `user sub` печатает его с
  литералом `SUB_PREFIX`, реальный префикс передаётся `--url-base`. Никаких
  новых портов/SNI: тот же vhost входа.

### D5. Миграция единственной учётки

Миграции как кода нет: новые поля имеют defaults, поэтому старый `state.json`
читается как есть (`enabled = true`, `sub_token = None`), ключи существующего
пользователя не меняются. Отдельный тест: fixture-state без новых полей →
`validate()` проходит → рендер даёт прежних клиентов.

## Risks / Trade-offs

- Перезапуск xray при `user add/remove/enable/disable` — короткий обрыв
  активных сессий; без `--config` состояние меняется локально, что исключает
  случайный рестарт. Атомарность (temp → `xray -test` → замена) сохраняет
  старый конфиг при ошибке.
- `disable` не рвёт уже установленные соединения мгновенно: новые клиенты
  появляются после рестарта xray, старые сессии доживают до таймаута.
- Подписка отдаётся по секрету в URL: утечка лога/прокси = компрометация
  учётки. Меры: `access_log off`, секретный префикс, `token-reset`.
- Один пользователь = одно устройство на вход. У человека два телефона — два
  пользователя; таблица identities (несколько ключей на юзера) в объём не
  входит.
- Без учёта трафика M5 не отвечает на «сколько кто израсходовал»; при
  необходимости — отдельный change (источники: xray stats по email, `awg show
  transfer` по пиру).
