# Proposal

## Why

Бинари `vpn-chain` и `amneziawg-go` сейчас собираются вручную на Mac и
копируются scp; версия/целостность не отслеживаются, а `install.sh` (M4)
должен качать готовое из Releases. Нужен CI/CD, который собирает, проверяет и
релизит артефакты на каждый push в main (паттерн vps-admin).

## What Changes

- GitHub Actions workflow: `cargo fmt --check`, `clippy -D warnings`,
  `cargo test` (+ `xray run -test` на матрице рендеров с pinned Xray v26.11.9).
- Кросс-сборка статических бинарей: `vpn-chain` (musl, amd64/arm64) и
  `amneziawg-go` (Go, CGO_ENABLED=0, amd64/arm64) с pinned-тегами.
- Auto-release: push в `main` → авто-инкремент тега `v0.1.x` → GitHub Release
  с бинарями и `sha256sums.txt`; секреты/адреса не попадают в артефакты.
- Установщик качает артефакты из последнего релиза (для приватного репо —
  токен на чтение артефактов через `--github-token`).

## Capabilities

### New Capabilities

- `ci-release`: автоматическая проверка/сборка/релиз бинарей vpn-chain и
  amneziawg-go с контролем версий и целостности.

## Impact

- Новый `.github/workflows/ci.yml` (или ci.yml + release.yml).
- Репозиторий `github.com/LankoRu/vpn-chain`, private → нужен токен для
  download; сборка Linux-мусл — в Ubuntu-runner'ах (не на Mac).
- Требует соблюдения запрета секретов в артефактах/логах.

## Out of scope

- M4 (install.sh), M5 (пользователи), M7 (recover).
- Деплой на серверы (только релиз артефактов).