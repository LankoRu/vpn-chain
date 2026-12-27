# Proposal

## Why

`scripts/deploy-exit.sh` поднимает выход, но регистрация на RU — ручные шаги:
перенос vless-ссылки, генерация SSH-ключа управления на RU с `from=`-ограничением,
`exit add` + render, записи в `recover.json`. На FR-деплое это дало половину
ошибок приёмки; без автоматизации «развернуть просто» не получается.

## What Changes

- Флаги `--ru-host <user@host>` и `--exit-name <имя>` (по умолчанию — первая
  метка домена выхода): после проверки выхода скрипт регистрирует его на RU.
- Регистрация идемпотентна: свой ssh-ключ управления на RU (создаётся при
  отсутствии, добавляется в `authorized_keys` выхода с `from=<IP RU>`),
  `IdentityFile` в `~/.ssh/config` RU, `exit add` только при отсутствии имени,
  render+`vpn-chain-test`, слияние `ssh_hosts`/`public_urls` в `recover.json`.
- Сбой регистрации не откатывает выход (он сам по себе готов), но завершает
  скрипт с понятной ошибкой.

## Capabilities

### Modified Capabilities

- `exit-provisioning`: регистрация готового выхода на RU-входе (ключ управления,
  state, recover.json) как часть автоматической развёртки.

## Impact

`scripts/deploy-exit.sh`, runbook `docs/exit-deploy.md` (§6), AGENTS-чек-лист.
Код Rust не меняется; реальные серверы — только по команде пользователя.

## Out of scope

Регистрация нескольких выходов за один запуск; ротация TG-секретов; провижининг
3x-ui-стеков (уже покрыт `provision exit`).
