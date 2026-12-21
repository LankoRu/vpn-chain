# Design

## Context

Тест-деплой (русский VPS → выход SE) выявил факты, которые M6 обязан
закодировать: flow=xtls-rprx-vision обязателен для Reality-TCP (иначе
`client flow is empty`); после `clients/add` нужен рестарт панели; XHTTP без
`sockopt.acceptProxyProtocol` не работает за nginx-stream (грабля #1).
Ручные правки на серверах уже сделаны — M6 их воспроизводит кодом.

## Goals / Non-Goals

**Goals:**
- Идемпотентный провижининг chain-инбаундов + AWG-пира + nginx-маркеров.
- Применение конфига с проверкой в живом config.json.
- Выдача готовых ссылок для `exit add`.

**Non-Goals:**
- Установщик/M5/M7/CI; миграция пользовательских инбаундов.

## Decisions

### D1. Что создаём на выходе

- `chain-reality`: vless+tcp+reality, отдельный клиент `vpn-chain-reality` с
  flow=xtls-rprx-vision, `tcpSettings.acceptProxyProtocol=true`, свой
  SNI-донор (пул, без коллизий с пользовательскими/telemt; `realitySettings`
  `dest`/`target` = `<SNI-донор>:443`), свободный localhost-порт.
- `chain-xhttp`: vless+xhttp+reality, отдельный клиент `vpn-chain-xhttp`,
  `sockopt.acceptProxyProtocol=true`, path случайный (у переиспользуемого
  инбаунда — его прежний), mode auto.
- AWG: пир `chain-ru-awg` в существующем amneziawg-инбаунде (обфускацию не трогаем).
- nginx SNI-карта: маркерные блоки `# BEGIN/END vpn-chain` (идемпотентная замена).

### D2. Применение и проверка

После API-изменений: перезапуск панели через SSH (`systemctl restart x-ui`),
затем чтение живого `config.json` (или API клиента) и проверка наличия клиента.
Не подтвердилось — ошибка, а не «наверное применилось».

### D3. Идемпотентность

Поиск по remark (`vpn-chain-*`) и email (`vpn-chain-reality`,
`vpn-chain-xhttp`, `chain-ru-awg`) до создания. Повторный запуск
переиспользует; при отсутствии — создаёт. Клиенты с чужими email (включая
существующего `chain-ru`, его `chain-ru-x` и telemt-пользователя `chain-ru`)
не переиспользуются и не изменяются: новые инбаунды получают собственных
клиентов. Существующий AWG-пир `chain-ru-awg` только читается для выдачи
конфига (без `clients/add`). Найденный старый chain-инбаунд с неверным
`dest/target`/PROXY-флагом чинится через `inbounds/update` (без изменения
идентичности/клиентов). SNI-блоки заменяются целиком, upstream-имена
совпадают с записями карты (`vpn_chain_r<port>`/`vpn_chain_x<port>`).

### D4. Транспорт вызовов — только SSH (без HTTP-клиента)

Панель 3x-ui слушает 127.0.0.1:PORT по HTTP (TLS терминирует nginx). Поэтому
HTTP-клиент и InsecureSkipVerify не нужны: все вызовы API выполняются НА выходе
через SSH (`curl` к 127.0.0.1:PORT), реквизиты читаются из /etc/shvpn/env.sh.
Один транспорт — системный `ssh` через CommandRunner (моки в тестах).
Ключи x25519 генерируются на выходе через `xray x25519` (без новых крейтов).

Альтернатива (ureq + rustls с отключённой проверкой сертификата) отклонена:
сложнее, требует ручного ServerCertVerifier и не даёт ничего — панель всё равно
доступна только с localhost.
### D5. Выдача реквизитов

Печатать reality-ссылку (с flow), xhttp-ссылку и AWG-конфиг (vpn://), плюс
готовую команду `vpn-chain exit add ...`. Ничего не коммитить; в tracked-файлы
не писать.

## Risks / Trade-offs

- Рестарт панели краток, но влияет на пользователей выхода — только по явной команде.
- Коллизии SNI с пользовательскими инбаундами — пул + проверка по карте.
- Разные версии 3x-ui — API стабилен (Bearer), payload из проверенных адаптеров.
- Реальный запуск не в CI: проверка — на моках + по команде пользователя.
### D6. XHTTP-путь поверх Reality

Chain-XHTTP на выходе — это VLESS+Reality+XHTTP (без TLS-сертификата), но
прежний парсер/рендер знали только XHTTP поверх TLS (`security=tls`).
`XhttpPath` получил опциональные `public_key`/`short_id`: парсер принимает
`security=reality` (обязательный `pbk`, опциональный `sid`) и сохраняет
прежний TLS-формат; рендер выбирает `realitySettings` при заданном
`public_key`, иначе — `tlsSettings`. Это позволяет готовой команде
`exit add` из `provision exit` разбирать реальные ссылки и давать рабочий
XHTTP-over-Reality outbound.
