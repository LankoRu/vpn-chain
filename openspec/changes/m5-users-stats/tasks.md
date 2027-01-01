# Tasks

Реализация M5 (пользователи + персональные подписки). Учёт трафика снят с
объёма по решению пользователя (2026-12-29) — см. proposal/Out of scope.
Локальная работа + мок-тесты; изменения на RU-сервере — только по команде.

## 1. Модель пользователей в state

- [x] 1.1 Модель `User` (id, name, reality_uuid, awg_public_key, awg_address) +
      валидация уникальности id/имён/UUID/ключей/IP. *Уже было из M1/M3
      (`src/state.rs`); проверено тестами round-trip/валидации.*
- [x] 1.2 Новые поля со значениями по умолчанию: `enabled` (true) и
      `sub_token` (Option); валидация токена (длина/уникальность).
      Проверка: юнит-тесты round-trip + чтение state без новых полей.
- [x] 1.3 Операции `add_user`/`remove_user`/`rename_user`/`set_user_enabled`/
      `ensure_sub_token`/`rotate_sub_token` (клон → mutation → validate →
      замена) с генерацией identity: UUID, AWG-пара, свободный IP подсети,
      следующий id. Проверка: тесты на temp-state (ошибки/идемпотентность,
      заполнение подсети, отсутствие client-ключа в state).

## 2. CLI user

- [x] 2.1 `vpn-chain user add/remove/list/show/rename/enable/disable/sub/
      token-reset` поверх state; с `--config/--unit` — render+apply и
      `apply_awg`, иначе — только state с подсказкой следующего шага.
      Проверка: интеграционные тесты на temp-state с mock-раннером/
      валидатором/рестартером.

## 3. Рендер и AWG-применение

- [x] 3.1 Фильтр `enabled` в Reality-клиентах (`reality_inbound`). Проверка:
      тест рендера — отключённый пользователь отсутствует, `xray run -test`
      проходит.
- [x] 3.2 Фильтр `enabled` в пирах AWG-входа (`entrance_setconf`). Проверка:
      тест setconf + существующий `tests/awg_apply.rs`.

## 4. Персональные подписки

- [x] 4.1 Сборка Reality-ссылки входа (pbk из `x25519_public`, sni/host =
      domain входа, sid, flow, fp) и текста подписки (ссылка + параметры
      AWG-входа). Проверка: юнит-тест на фикстуре state (round-trip через
      `parsers::parse_vless`).
- [x] 4.2 `user sub <name|id>` — ленивая выдача токена + печать подписки и
      URL; `user token-reset <name|id>` — новый токен. Проверка: CLI-тесты
      (токен стабилен между вызовами, reset меняет путь).
- [x] 4.3 Роут панели `GET /sub/<token>`: 200 (текст), 404 (нет такого
      токена / пользователь удалён), 403 (отключённый). Проверка: тесты
      `panel::server::route`.
- [x] 4.4 Шаблон `config/nginx-sub-location.conf.tpl` (секретный префикс, без
      `auth_basic`, `limit_req`, `proxy_pass` на loopback, `access_log off`).
      Проверка: конвенция как в `nginx-panel-location.conf.tpl`; `nginx -t` —
      на сервере по команде.

## 5. Совместимость и приёмка

- [x] 5.1 Миграция текущей единственной учётки: state до M5 читается, ключи и
      рендер не меняются. Проверка: тест на фикстуре без новых полей.
- [x] 5.2 Обновить `README.md`/`docs/` (раздел пользователей и подписок) и
      `AGENTS.md` (структура: `src/users.rs`, новый шаблон nginx).
- [x] 5.3 Полный прогон: `cargo fmt`, `cargo clippy --all-targets -- -D
      warnings`, `cargo test`, `xray run -test` на сгенерированном конфиге.
      Проверка: зелёные.
- [x] 5.4 Применить на RU-сервере (2027-01-01): `user add`/`sub`/`disable`/
      `enable`/`token-reset`/`remove` с `--config --unit vpn-chain-xray`;
      снаппет nginx с секретным префиксом; снаружи проверено 200 (ссылка),
      403 (отключённый), 404 (чужой/отозванный токен). Конфиг после add
      отличался от бэкапа только добавлением клиента `user-2-reality`
      (routing/outbounds идентичны); пиры AWG 1→2→1; устройство пользователя
      ходило через `se-reality` во время проверок. Серверный префикс — в
      gitignored `servers/` и `/etc/vpn-chain/sub.env` (0600).
