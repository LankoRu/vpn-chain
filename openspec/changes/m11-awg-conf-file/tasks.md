# Tasks

## 1. Скачивание конфига AWG

- [x] 1.1 `Reply`: поле `headers: Vec<(String, String)>`, конструкторы
  пустой вектор, builder `with_header`; цикл отдачи добавляет заголовки.
- [x] 1.2 Маршрут `GET /awg-conf?user=…&nonce=…`: проверка nonce → новая
  пара ключей → `set_user_awg_identity` → `entrance_client_config` →
  сохранение state → `note_user_op` + `mark_dirty` → ответ `text/plain` с
  `Content-Disposition: attachment; filename="vpn-chain-awg-<id>.conf"` и
  `Cache-Control: no-store`; отказы 403/404/500 без изменения state.
- [x] 1.3 `user_modal`: под textarea параметров AWG — ссылка-кнопка
  «Скачать конфиг AWG (.conf)» (`{nonce}` через inject_nonce) и
  предупреждение про ротацию/«Применить к входу»; правка текстов «только
  CLI» во вкладке и в листе «новая учётка».

## 2. Диалог не переоткрывается опросами

- [x] 2.1 `PAGE_JS`: `htmx:afterSwap` принимает событие; `syncSheet()` —
  только когда цель свопа `#sheet-body`; комментарий обновить.

## 3. Проверки

- [x] 3.1 Юнит-тесты: маршрут отдаёт файл с приватником и заголовками,
  меняет публичный ключ в state и pending_ops; неверный nonce — 403 без
  изменений; в модалке есть ссылка скачивания; нет `entrance.awg` — нет
  кнопки; `PAGE_JS` больше не зовёт `syncSheet` на любой своп.
- [x] 3.2 `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test` зелёные;
  `openspec validate m11-awg-conf-file` проходит.
