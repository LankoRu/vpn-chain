# Tasks

Финализация документации и приёмка. Серверы не затрагиваются.

## 1. README.md

- [ ] 1.1 Актуализировать архитектуру (RU-вход Reality+AWG → выходы SE/NL, XHTTP-over-Reality, пины, Telegram WEB-прокси через RU) диаграммой. Проверка: сверка с specs/кодом.
- [ ] 1.2 Описать установку (install.sh), CLI (таблица), подписки, источники списков, ограничения, troubleshooting. Проверка: команды в README соответствуют CLI.

## 2. AGENTS.md и docs

- [ ] 2.1 Актуализировать AGENTS.md (состояние, структура, конвенции, грабли: flow, Host/telemt, nginx 1.24, tproxy-семейство, WG_PROCESS_FOREGROUND, 64КБ-пробы). Проверка: ревью.
- [ ] 2.2 Свести docs (awg/lists/telegram-web-proxy/install); добавить ссылки. Проверка: консистентность путей/портов.

## 3. Финальный прогон

- [ ] 3.1 cargo fmt --check, cargo clippy --all-targets -D warnings, cargo test, xray -test матрица, shellcheck install.sh. Проверка: все зелёные.
- [ ] 3.2 Скан tracked-файлов и истории (`git log -p`) на IP/секреты; проверить .gitignore (target/.tmp/servers). Проверка: 0 находок.
- [ ] 3.3 openspec validate --all + doctor. Проверка: valid.

## 4. Приёмка

- [ ] 4.1 Финальный коммит документации (по команде); push — только по команде. Проверка: git status чистый.