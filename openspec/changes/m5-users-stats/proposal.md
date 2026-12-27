# Proposal

## Why

Сейчас на RU-входе одна учётная запись (один Reality-UUID и один AWG-пир) на
все устройства. Нельзя завести отдельного пользователя, отозвать устройство,
видеть, кто сколько трафика израсходовал, выдать персональную подписку.
В vps-admin эта задача уже решена (users/identities/дельты трафика) — переносим
ту же модель в vpn-chain (Rust).

## What Changes

- Мульти-пользователи в state: `users` с id/именем, отдельными identity на
  каждый вход (Reality UUID и AWG-пир с ключом/IP) и флагами включения.
- Учёт трафика per-user: модель vps-admin, портированная в Rust — users,
  identities (identity → user), traffic_deltas (service, identity, ts, bytes)
  в SQLite; источники: xray stats API (по email `user-<id>-reality`) и
  `awg show transfer` (по пиру); сбор раз в ~5 мин, дельты от cumulative с
  обработкой сброса, retention 90 дней, агрегация `GROUP BY user_id`.
- CLI: `user add/remove/list/show`, `stats [--user]`; персональные подписки
  `/sub/<token-user>` (Reality-ссылка с flow + AWG-конфиг).
- Рендер и AWG apply подхватывают пользователей из state (клиенты Reality,
  пиры AWG); удаление пользователя убирает его из конфига/интерфейса.
- Инварианты: identity не меняется при переименовании; у юзера отдельные
  identity на каждый вход (общая учётка на двух входах запрещена).

## Capabilities

### New Capabilities

- `users-traffic`: управление пользователями мультивходового RU-входа и учёт
  их трафика по двум входам (Reality + AWG), с персональными подписками.

## Impact

- Новые: `src/users.rs` (state-операции/подписки), `src/traffic.rs` (SQLite
  дельты, сбор), расширение CLI/render/awg_apply, тесты и фикстуры.
- Новые крейты: rusqlite (bundled), ureq уже есть; stats API xray (gRPC/HTTP).
- Затрагивает рабочий RU-вход (state-формат, конфиг) — миграция существующей
  единственной учётки в мульти-схему без потери ключей.
- Реальные серверы — только по команде пользователя.

## Out of scope

- M4 (установщик), M7 (recover), CI/CD.
- Веб-панель/Telegram-бот (только CLI).
- Изменение существующих выходов (SE/NL) и их пользователей.