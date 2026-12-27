# Tasks

Реализация M5 (пользователи + статистика). Локальная работа + мок-тесты;
изменения на RU-сервере — только по команде пользователя.

## 1. Модель пользователей в state

- [ ] 1.1 Расширить State: users (id, name, reality_uuid, awg_public_key, awg_address, enabled) + валидация уникальности id/имён/UUID/ключей/IP. Проверка: юнит-тесты round-trip/валидации.
- [ ] 1.2 Операции add_user/remove_user/rename с идемпотентностью и генерацией identity (uuid, awg-ключи, свободный IP подсети). Проверка: тесты на temp-state (моки генерации).

## 2. CLI user

- [ ] 2.1 `vpn-chain user add/remove/list/show` поверх state: add → render+apply + awg apply; remove → то же; идемпотентность/ошибки. Проверка: интеграционные тесты на temp-state с мок-раннером.

## 3. Учёт трафика

- [ ] 3.1 SQLite-схема (rusqlite): users/identities/traffic_deltas + миграция из state; retention 90 дней. Проверка: тесты на temp-db.
- [ ] 3.2 Коллекторы: xray stats (по email `user-<id>-reality`), awg show transfer (по ключу пира); дельты от cumulative + обработка сброса. Проверка: мок-тесты (сброс, новые юзеры, сумма per user).
- [ ] 3.3 `vpn-chain stats collect` и `vpn-chain stats [--user] [--period]`; таймер сбора ~5 мин. Проверка: тесты агрегации по двум сервисам.

## 4. Персональные подписки

- [ ] 4.1 Токены подписок на пользователя; `/sub/<token-user>` (nginx-заглушка + генерация файлов) — reality+awg; отзыв при удалении (404). Проверка: тесты генерации/отзыва; nginx-конфиг шаблон.

## 5. Совместимость и приёмка

- [ ] 5.1 Миграция текущей единственной учётки — ключи не менять, Reality/AWG продолжают работать. Проверка: тест миграции.
- [ ] 5.2 Полный прогон cargo test + clippy --all-targets -D warnings + fmt + xray -test. Проверка: зелёные.
- [ ] 5.3 (по команде) Применить на RU-сервере и проверить: user add/remove, stats, подписка.