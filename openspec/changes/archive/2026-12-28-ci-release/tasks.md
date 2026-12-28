# Tasks

Реализация CI/CD для `github.com/LankoRu/vpn-chain`.

## 1. Workflow проверок

- [x] 1.1 `.github/workflows/ci.yml`: job test (fmt/clippy/test, скачивание Xray v26.11.9 в .tmp для xray_render). Проверка: локальный прогон команд + YAML-валидность.
- [x] 1.2 Кэш cargo/Go в workflow; таймауты; минимальные permissions. Проверка: ревью workflow.

## 2. Сборка бинарей

- [x] 2.1 Матрица build amd64/arm64: vpn-chain (musl, статический), amneziawg-go (Go 1.25, CGO_ENABLED=0, тег v3.1.20261116). Проверка: `file`/`ldd` (static), `--version` каждого артефакта.
- [x] 2.2 Проверка, что артефакты не содержат секретов/адресов (grep перед upload). Проверка: шаг guard в workflow.

## 3. Авторелиз

- [x] 3.1 Job release (if push main, needs test+build): бамп тега v0.1.x, создание Release, загрузка vpn-chain/amneziawg-go (amd64/arm64) + sha256sums.txt. Проверка: dry-run на ветке/PR (без реального тега) + ревью.
- [x] 3.2 (по команде) Push main → проверить, что созданы тег и Release с sha256sums. Проверка: Releases API.

## 4. Интеграция с установщиком

- [x] 4.1 Имена артефактов зафиксированы релизом v0.1.0: `vpn-chain-linux-{amd64,arm64}`,
  `amneziawg-go-linux-{amd64,arm64}`, `sha256sums.txt`. Скачивание с приватного
  Releases требует токен (для M4: `--github-token`) — факт зафиксирован в M4 design.