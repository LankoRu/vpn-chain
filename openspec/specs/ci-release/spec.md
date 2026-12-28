# ci-release Specification

## Purpose

CI/CD для vpn-chain: проверка кода и сборка статических бинарей (vpn-chain,
amneziawg-go), авторелиз с артефактами и sha256 на push в main.

## Requirements

### Requirement: Проверка на каждый push/PR

Workflow SHALL запускать `cargo fmt --check`, `cargo clippy --all-targets -D
warnings`, `cargo test` и `xray run -test` на матрице рендеров с pinned Xray
v26.11.9. Красный хотя бы одной проверки SHALL блокировать релиз.

#### Scenario: Сломанный формат блокирует релиз

- **WHEN** push в main с неотформатированным кодом
- **THEN** workflow падает, релиз/тег не создаётся

### Requirement: Статические бинари amd64/arm64

CI SHALL собирать статические бинари `vpn-chain` (musl) и `amneziawg-go`
(CGO_ENABLED=0) для linux amd64 и arm64 с pinned-версиями/тегами и SHALL
проверять, что бинарь статический (file/ldd) и запускается (`--version`).

#### Scenario: Проверка статичности

- **WHEN** бинарь собран
- **THEN** CI подтверждает статическую линковку и вывод версии до релиза

### Requirement: Авторелиз и целостность

Push в main SHALL создавать (при зелёных проверках) очередной тег `v0.1.x` и
GitHub Release с бинарями vpn-chain/amneziawg-go (amd64/arm64) и
`sha256sums.txt`. Артефакты SHALL NOT содержать секретов/адресов.

#### Scenario: Релиз с sha256

- **WHEN** CI зелёный на main
- **THEN** создаётся тег v0.1.x и Release с бинарями и sha256sums.txt

### Requirement: Установщик качает артефакты

`install.sh` / `vpn-chain` SHALL уметь скачивать артефакты последнего релиза
(с проверкой sha256) и SHALL поддерживать приватный репозиторий (токен на
чтение через флаг/окружение).

#### Scenario: Скачивание с проверкой sha256

- **WHEN** установщик качает бинарь из Release
- **THEN** он сверяет sha256 и отказывается при несовпадении
