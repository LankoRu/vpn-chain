# Design

## Context

Тест-деплой на RU-сервере (Ubuntu 24.04, 366 МБ RAM, MIPS-подобные ограничения
не важны — amd64) показал рабочий набор: бинари в /usr/local/bin, xray
v26.11.9, amneziawg-go (Go), awg/awg-quick; /etc/vpn-chain (state, xray.json,
lists.json, cert, ключи 600); systemd-юнит vpn-chain-xray; nginx-заглушка
127.0.0.1:8443 с LE-сертом (TLS-ALPN-01); nft (awg apply); подписка
/var/www/sub статиком.

## Goals / Non-Goals

**Goals:** воспроизводимый идемпотентный install.sh для RU-входа; безопасное
обновление без потери state/ключей/сертификатов; откат при сбое.

**Non-Goals:** установка на зарубежные выходы (там shvpn), пользователи/статистика
(M5), recover (M7), CI (отдельный change).

## Decisions

### D1. Источник бинарей

vpn-chain и amneziawg-go — из GitHub Releases (CI); fallback: сборка из
исходников (Go для amneziawg-go, cargo для vpn-chain, если есть toolchain).
xray — pinned v26.11.9 (URL релиза + проверка `xray version`); awg/awg-quick —
из релиза amneziawg-tools (fallback — сборка). Все скачивания — с проверкой
sha256 (где есть) и версии; бинарь не заменяется, если проверка не прошла.

### D2. Структура на сервере

- `/etc/vpn-chain/` — state.json, xray.json, lists.json, awg/, cert/, ключи
  (600/700); `state.json`/ключи НЕ перезаписываются без `--force`.
- `/usr/local/bin/` — vpn-chain, xray, amneziawg-go, awg, awg-quick.
- `/usr/local/share/xray/` — geosite.dat/geoip.dat.
- systemd: `vpn-chain-xray`, `vpn-chain-awg@` (шаблон), `vpn-chain-lists.timer`
  (+service), recover-юнит (если бинарь поддерживает).
- nginx: заглушка 127.0.0.1:8443 ssl (LE m0p-домен), подписка alias в /var/www/sub.

### D3. Сертификат

acme.sh standalone TLS-ALPN-01 на 443 (порт 80 не открывается); при уже
действующем xray на 443 acme не сможет занять порт — тогда установщик
использует режим `--alpn` с временной остановкой xray (как на ручном деплое) или
DNS-01 при наличии токена. Права на cert — 600, reload nginx.

### D4. ufw и swap

ufw: deny incoming, allow 22/tcp, 443/tcp, 443/udp; порт 80 не открывать.
swap 1G (fallocate/mkswap/swapon + fstab) если < 512 МБ RAM и swap нет.

### D5. Проверки и откат

Каждый шаг: снапшот изменяемых файлов в /tmp/vpn-chain-install-*.bak; после
ренедера — `xray run -test`, restart, `systemctl is-active`; smoke через
127.0.0.1 socks. При сбое — восстановить снапшот и вернуть ненулевой код.

## Risks / Trade-offs

- TLS-ALPN-01 на занятом 443: нужна остановка xray (короткий простой) при
  первичном выпуске; обновление — reload себя же через ufw-хук.
- Разные ОС (Ubuntu 24.04/26.04, Debian): проверка пакетов (nginx 1.24:
  `listen ... ssl http2`), fallback команд.
- Скачивание с GitHub из РФ может быть недоступно — fallback-сборка/зеркало.