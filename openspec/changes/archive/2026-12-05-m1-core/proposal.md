# Proposal

## Why

Сервису vpn-chain нужен фундамент. Постановка уточнена (explore 2026-11-28, v3):
~10 пользователей (список растёт), два входа-подстраховки на русском VPS
(VLESS+Reality self-steal TCP/443 + AmneziaWG 3.1 UDP/443, оба в Amnezia-приложении),
сплит «RU напрямую со второго IP, заблокированные/Telegram — через цепочку»,
N зарубежных выходов с перебором reality/xhttp/awg. shvpn/telemt выводятся.
Первая веха (M1) — ядро: единый источник правды и корректный генератор
xray-конфига, на которые опираются списки, AWG-обвязка, юзеры, provision и recover.

## What Changes

- Cargo-проект: единый бинарь `vpn-chain` (Rust, edition 2021), подкоманды clap.
- Модель состояния `state.json`: вход (домен, Reality-параметры, egress-IP),
  пользователи (identity на каждый вход), выходы (пути reality/xhttp/awg, fwmark,
  force), строгие пины, кастомные правила, параметры проб, маршрут по умолчанию.
- Парсеры подключений: `vless://` (reality/xhttp), AmneziaWG `.conf` (параметры
  3.1 байт-в-байт), `vpn://` (base64url).
- Детерминированный рендер `xray.json`: reality-инбаунд (self-steal) +
  dokodemo-door tproxy для AWG-подсети, outbound'ы путей на выход, balancers
  leastPing + fallbackTag, burstObservatory (GET 64 КБ), общий роутинг
  (private → пины → RU → списки → default), блок QUIC с AWG-входа, DNS через
  RU-резолвер, freedom (sendThrough=ru_egress_ip только если задан; v1 — один IP),
  тестовые SOCKS на путь, stats API.
- Атомарное применение: рендер → temp → `xray run -test` → замена → рестарт.
- Минимальный CLI: `init`, `render`, `exit add/remove/list/show`.
- Тесты: cargo test + `xray -test` на рендерах (локальный бинарь v26.11.9).
- Серверных шагов нет: вся работа локальная.

## Capabilities

### New Capabilities

- `chain-config`: единый источник правды — вход, пользователи, выходы и пути,
  пины, кастомные правила, инварианты и операции над ними.
- `link-parsing`: импорт параметров подключения из vless://, vpn:// и конфигов
  AmneziaWG в нормализованное представление путей выхода.
- `xray-rendering`: детерминированная генерация xray-конфига из состояния и
  списков — инбаунды, outbound'ы, балансировка, пробы, порядок роутинга.
- `config-apply`: безопасное применение — валидация до замены, атомарность, рестарт.

### Modified Capabilities

(нет — specs проекта пусты, первая веха)

## Impact

- Новые файлы: `Cargo.toml`, `src/`, `tests/`, фикстуры.
- Крейты M1: clap, serde, serde_json, base64, ipnet, anyhow, thiserror.
- Принцип: проверенные паттерны vps-proxy (учёт трафика per-user — модель
  vps-admin, отдельные identity на вход, дельты, идемпотентный провижининг)
  переносим в Rust, а не изобретаем; сервис vps-admin не используется (design D1/D2).
- Внешняя зависимость для тестов: бинарь Xray v26.11.9 (локально, не коммитится).
- Серверы не затрагиваются; деплой и провижининг — отдельные команды пользователя.

## Out of scope

- Списки/обновлятор (M2), AWG-интерфейс и nft-юниты (M3/M4), установщик (M4),
  CLI юзеров и статистика (M5), provision (M6), recover (M7), CI/CD, документация (M8).
- Генерация nftables-правил и systemd-юнитов (серверная обвязка — M3/M4).
- Любые изменения на серверах, деплой, push в origin.