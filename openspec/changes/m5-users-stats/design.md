# Design

## Context

State уже содержит `users: [{id, name, reality_uuid, awg_public_key,
awg_address}]` (M1/M3), рендер строит клиентов Reality/пиры AWG из users,
CLI пока не умеет ими управлять; учёта трафика нет. В vps-admin модель
users/identities/traffic_deltas проверена в продакшне — переносим.

## Goals / Non-Goals

**Goals:** мульти-пользователи (Reality + AWG), учёт трафика per-user,
персональные подписки, CLI; без ломки существующего state/входа.

**Non-Goals:** веб-панель/бот, установщик, recover, CI.

## Decisions

### D1. Модель данных (порт vps-admin)

SQLite `/etc/vpn-chain/users.db` (rusqlite, bundled):
- `users(id INTEGER PK, name TEXT UNIQUE, enabled, created_at)`
- `identities(id, user_id, service TEXT, identity TEXT, address TEXT,
  UNIQUE(service, identity))` — service: `reality` | `awg`; identity —
  reality_uuid / awg_public_key.
- `traffic_deltas(service, identity TEXT, ts INTEGER, bytes INTEGER)` + индекс
  по (service, identity, ts); retention 90 дней.
- last-seen cumulative in-memory/таблица `counter_state` для дельт.

Агрегация: `SELECT user_id, service, SUM(bytes) ... JOIN identities GROUP BY
user_id, service`.

### D2. Источники трафика

- Reality: xray stats API (gRPC `StatsService` или HTTP API на 10085) —
  `user>>>user-<id>-reality>>>traffic>>>uplink/downlink` (email формирует
  рендер из id; пользователь как источник по email).
- AWG: `awg show awg-in transfer` (или `dump`) — cumulative rx/tx по пиру;
  сопоставление по `awg_public_key` из identities.
- Сбор: подкоманда `vpn-chain stats collect` (таймер раз в ~5 мин) и
  `vpn-chain stats [--user] [--period]`.

### D3. Пользователи в state и CLI

CLI пишет пользователей в state.json (users), затем render → apply и
awg apply (перерендер пиры). `user add <name>` генерирует reality uuid
(`/proc/sys/kernel/random/uuid` или xray uuid), AWG ключи (`awg genkey/pubkey`),
свободный IP из подсети входа; `user remove <name>` убирает из state (и
renames identity? нет — удаляет; удаление AWG пира — пересоздание setconf).
Идемпотентность: повторный add с тем же именем — ошибка «уже существует».

### D4. Персональные подписки

Токен (32 hex) на пользователя в users.db/state; nginx-заглушка отдаёт
`/sub/<token-user>` → тот же рендер подписки (reality с flow; awg — отдельным
блоком/файлом). Удаление — токен инвалидируется (404).

### D5. Миграция

При первом запуске: если users в state есть, а users.db пуст — засеять
users/identities из state (id/name/reality_uuid/awg_public_key), ничего не
меняя в state. Совместимость с существующим `user-1-reality` и пиром.

## Risks / Trade-offs

- xray gRPC/API для stats — дополнительная зависимость (можно HTTP API
  `/panel`? в xray API — StatsService по gRPC; простой путь — поднять
  `xray api statsquery --reset` через CommandRunner). Выбор: запускать
  `xray api statsquery` раз в 5 мин через CommandRunner (без нового крейта).
- SQLite в 600, файл на сервере; backup — в /etc/vpn-chain.
- Изменение state-формата требует миграции (D5).
- Перезапуск xray при user add/remove — короткий обрыв активных сессий (по
  команде).