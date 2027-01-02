# Tasks

## 1. Стабильный конфиг AWG (приватник в state)

- [x] 1.1 `state.rs`: `User.awg_client_private_key: Option<String>` (serde
  default/skip), `set_user_awg_identity` + параметр приватника, валидация
  парности ключей.
- [x] 1.2 `users.rs`: `add_user` кладёт выпущенный приватник в учётку;
  `cli.rs`: обновить вызовы (issue/full → Some, `--public-key` → None).
- [x] 1.3 `panel/server.rs`: `sheet_data` собирает `entrance_client_config`
  из сохранённого приватника; `GET /awg-conf` без мутации (403/404/409/200,
  attachment+no-store); `POST /action/user-awg-issue` через `user_mutation`.
- [x] 1.4 `panel/html.rs`: в модалке — textarea полного конфига (копировать)
  + ссылка скачивания; при отсутствии приватника — объяснение + кнопка
  «Выпустить конфиг AWG» с hx-confirm; правка текстов вкладки/новой учётки.

## 2. Список неприменённых изменений

- [x] 2.1 `Shared`: журнал `Vec<String>` (push/clear, cap), очистка при
  успешном применении.
- [x] 2.2 `user_mutation`: запись человекочитаемого итога при `affects_config`.
- [x] 2.3 `users_pending`: баннер перечисляет пункты + число; без журнала и
  с divergent — общая строка.

## 3. Ресурсы сервера

- [x] 3.1 `status.rs`: парсеры `/proc/meminfo`, `/proc/loadavg`, ядер; поле
  `Sys` в снимке (None без /proc).
- [x] 3.2 `html.rs`: чипы RAM/swap/CPU в сводке шапки, warning-стиль при
  нехватке памяти/swap; автообновление общим циклом rail.

## 4. Диалог не переоткрывается опросами

- [x] 4.1 `PAGE_JS`: `htmx:afterSwap` принимает событие; `syncSheet()` —
  только когда цель свопа `#sheet-body`.

## 5. Проверки

- [x] 5.1 Тесты: парность ключей в state; conf в модалке == файл GET
  `/awg-conf`; GET не меняет state/journal; issue-действие ротит и пишет
  журнал; баннер со списком; очистка после apply; парсеры /proc на фикстурах;
  `PAGE_JS`-гейт; обновление существующих тестов модалки/выдачи.
- [x] 5.2 `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`;
  `openspec validate m11-awg-conf-file`.
