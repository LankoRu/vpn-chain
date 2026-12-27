# Design

## Context

Репозиторий `github.com/LankoRu/vpn-chain` (private), ветка main. Код Rust
(единый бинарь vpn-chain) + amneziawg-go (Go, тег v3.1.20261116). Локальная
кросс-сборка делалась cargo-zigbuild + Go (Mac) — в CI нужна Linux-среда.
Xray v26.11.9 нужен для `xray run -test` в тестах (скачивается в CI, не в
репо).

## Goals / Non-Goals

**Goals:** проверки (fmt/clippy/test + xray -test), сборка статических
бинарей amd64/arm64, авторелиз `v0.1.x` + sha256sums; секреты не в артефактах.

**Non-Goals:** деплой, подпись артефактов, musl-бинарь xray (берётся из
upstream releases), установщик (M4).

## Decisions

### D1. Jobs

- `test`: ubuntu-latest, rust stable (1.90+?), `rustup target` musl; скачать
  xray v26.11.9 (linux-64), распаковать в .tmp; `cargo fmt --check`,
  `cargo clippy --all-targets -D warnings`, `cargo test`,
  `VPN_CHAIN_XRAY_BIN=.tmp/xray/xray cargo test --test xray_render`.
- `build`: matrix (amd64/arm64): vpn-chain через cargo-zigbuild/musl-cc
  (или `cargo build --target x86_64-unknown-linux-musl` + `ldd`-проверка);
  amneziawg-go: `GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build` (Go 1.25,
  тег v3.1.20261116, явный version.go); проверить `file` (statically linked)
  и `--version`.
- `release` (needs test+build, if push main): бамп последнего `v0.1.x` (git
  tag, push), собрать sha256sums.txt (sha256sum) и загрузить в Release.

### D2. Секреты и приватность

`GITHUB_TOKEN` с permissions contents: write. Артефакты не должны включать
.env/servers/.tmp; проверка grep на паттерны адресов/секретов перед
upload (на всякий).

### D3. Версии

Пины в workflow/env: XRAY_VERSION=v26.11.9, AMNEZIAWG_GO_TAG=v3.1.20261116,
GO_VERSION=1.25.x; версия vpn-chain — из Cargo.toml. Тег v0.1.x инкрементится
от последнего.

## Risks / Trade-offs

- Приватный репо: `GITHUB_TOKEN` для скачивания установщиком — отдельный
  токен с правом contents:read (M4).
- GitHub Actions минуты/лимиты — один workflow, кэш cargo.
- Кросс-компиляция arm64 мусли на ubuntu (gcc-aarch64-linux-musl или
  cargo-zigbuild через pip/zig — выбрать простой рабочий способ).