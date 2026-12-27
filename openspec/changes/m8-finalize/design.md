# Design

## Context

В репо уже есть README.md (краткий), AGENTS.md (обновлялся по ходу),
docs/awg.md, docs/lists.md, docs/telegram-web-proxy.md. За сессии появились
новые факты: XHTTP-over-Reality, NL как второй выход, пины, AWG-вход, веб-прокси
через RU, диагностика/грабли (flow, Host, nginx 1.24, tproxy-семейство,
WG_PROCESS_FOREGROUND). Нужна финальная сверка.

## Goals / Non-Goals

**Goals:** единый актуальный набор docs; полный прогон; чистая история без
секретов; финальная приёмка.

**Non-Goals:** новый функционал; изменение поведения.

## Decisions

### D1. Структура документации

- README.md — обзор, архитектура (диаграмма), установка (install.sh), CLI
  (таблица подкоманд), подписки/Telegram WEB/выходы, источники списков,
  ограничения, troubleshooting, ссылки на docs.
- AGENTS.md — состояние, структура репо, конвенции, правила OpenSpec, запрет
  секретов/адресов, грабли.
- docs/: install.md (M4), awg.md, lists.md, telegram-web-proxy.md, recover.md
  (M7), users.md (M5) — по мере готовности.
- Все адреса/секреты — только в servers/ (gitignored) и памяти агента.

### D2. Проверочный чек-лист приёмки

cargo fmt --check; clippy --all-targets -D warnings; cargo test; xray -test
матрица (pinned v26.11.9); shellcheck install.sh; grep IP/секретов в
tracked-файлах и `git log -p`; `.gitignore` target/.tmp/servers; openspec
validate --all; doctor.

### D3. Git-гигиена и релиз

Коммиты осмысленными сообщениями; теги — из CI (ci-release); финальный
коммит документации; push — по команде пользователя.

## Risks / Trade-offs

- Документация устаревает при последующих правках кода — правило: изменение
  поведения сопровождается правкой README/specs (OpenSpec).
- Секреты уже могли попасть в прошлые коммиты — чек-лист включает скан истории
  и переписывание при находке.