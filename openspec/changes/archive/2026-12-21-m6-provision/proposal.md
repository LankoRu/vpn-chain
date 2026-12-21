# Proposal

## Why

Ручной провижининг выходов на тест-деплое вскрыл три грабли: Xray 26.11.9
отклоняет VLESS+Reality+TCP без `flow=xtls-rprx-vision`; после правок панели
3x-ui не применяет конфиг без рестарта; XHTTP-инбаунд без
`sockopt.acceptProxyProtocol` не работает за nginx-stream. Повторять это руками
нельзя — нужен воспроизводимый провижининг выходов из vpn-chain.
M6 добавляет подкоманду `provision`: выделенные chain-инбаунды на выходе,
AWG-пир, рестарт панели, выдача ссылок/конфигов для `exit add`.

## What Changes

- Подкоманда `vpn-chain provision` (с рабочей машины, SSH к выходу):
  - чтение `XUI_PORT`/`XUI_TOKEN` из `/etc/shvpn/env.sh` (или флагов);
  - идемпотентное создание ВЫДЕЛЕННЫХ chain-инбаундов (свои ключи/SNI/path,
    remark `vpn-chain-*`): reality+tcp с `flow=xtls-rprx-vision` и
    `tcpSettings.acceptProxyProtocol`, xhttp с `sockopt.acceptProxyProtocol`;
  - AWG-пир `chain-ru-awg` в существующем amneziawg-инбаунде (обфускацию не трогать);
  - маркерные блоки в nginx SNI-карте + `nginx -t` + reload;
  - **рестарт панели** после изменений (грабля: без рестарта конфиг не применяется)
    с проверкой, что клиент попал в живой конфиг;
  - выдача ссылок (reality с flow, xhttp) и AWG-конфига для `exit add`, секреты
    только в stdout/файл, не в git.
- HTTP-клиент 3x-ui (Bearer + браузерный UA) и SSH-исполнитель через системный ssh.
- CLI: `provision exit --host ... [--name]`, `provision status`.
- Тесты на моках (HTTP/SSH): payload'ы, flow/acceptProxyProtocol, рестарт, идемпотентность.
- Серверных шагов в CI нет: реальный запуск — только по явной команде пользователя.

## Capabilities

### New Capabilities

- `exit-provisioning`: воспроизводимый провижининг выходов — выделенные
  chain-инбаунды (Reality с flow, XHTTP с PROXY), AWG-пир, nginx-маркеры,
  применение конфига и выдача реквизитов подключения.

## Impact

- Новые файлы: `src/provision.rs`, тесты, docs.
- Крейты: ureq уже есть; SSH — системный `ssh` через `CommandRunner` (переиспользовать).
- Потребляет: state (для записи exit-путей), parsers, CLI.
- Серверы: скрипт пишется и тестируется на моках; реальный запуск — отдельная команда.

## Out of scope

- Установщик (M4), юзеры/статистика (M5), recover (M7), CI/CD.
- Миграция существующих пользовательских инбаундов выхода.
- Любые изменения серверов без явной команды пользователя.