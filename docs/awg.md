# AWG-туннели: userspace, tproxy и марки (M3)

Сторона ОС цепочки: AWG-интерфейсы входа и выходов (userspace
`amneziawg-go`, без модуля ядра), маршрутизация трафика по fwmark и nft-правила
tproxy. Проверяется на моках: реальные интерфейсы создаются только на деплое.

## Режим: userspace amneziawg-go

Интерфейс создаёт `amneziawg-go -f <iface>` — процесс держит TUN-устройство,
которое видно в ядре, поэтому nft/`ip` работают с ним как с обычным интерфейсом.
Модуль ядра AWG на сервере не используется; на выходах kernel AWG через 3x-ui не
трогаем. Бинарь — static (`CGO_ENABLED=0`, Go 1.25), ставится установщиком (M4).

## Имена интерфейсов и марки

| Что | Имя / значение |
|---|---|
| Вход (сервер, UDP/443) | `awg-in` |
| Выход `se` | `awg-se` (имя `awg-<выход>`) |
| Марка tproxy входа | `1` |
| Таблица доставки tproxy | `100` (`ip route replace local default dev lo table 100`) |
| Марка выхода | `fwmark` выхода из состояния, от `0x100` |
| Таблица выхода | равна его fwmark (`ip route replace default dev awg-<name> table <fwmark>`) |

Марки 1-2 зарезервированы под tproxy — марка выхода с ними не совпадает,
иначе получается петля маршрутизации. Ядро проверяет это при валидации
состояния.

Трафик к xray: `freedom` выхода ставит `sockopt.mark` = fwmark выхода, ядро
по правилу `ip rule fwmark <mark> lookup <table>` отправляет пакет в интерфейс
AWG-выхода. Обратный трафик (пакеты от пиров AWG-входа) доставляется в xray
через tproxy.

## nft-правила входа (tproxy)

Своя таблица `inet vpn_chain` пересоздаётся целиком — чужие правила не
затрагиваются. Правила:

```
iifname "awg-in" ip saddr 10.9.0.0/24 meta l4proto { tcp, udp } \
    tproxy to 127.0.0.1:12345 meta mark set 1
meta mark 1 accept   # в цепочке input — ОБЯЗАТЕЛЬНО
```

Порт 12345 — dokodemo-инбаунд xray из рендера (`followRedirect: true`).
Правило `input mark 1 accept` обязательно: без него TPROXY-пакеты с
dport ≠ 443 дропаются input-хуком.

## Импорт ссылки Amnezia Premium

Если ссылка `vpn://` содержит полный профиль AmneziaWG, передайте её через stdin,
чтобы не оставлять ссылку в аргументах процесса. Например, в Bash:

```bash
read -rsp 'Ссылка vpn://: ' link; printf '\n'
printf '%s\n' "$link" | vpn-chain --state /etc/vpn-chain/state.json \
  exit add premium --force awg --awg -
unset link
```

Запускайте с правом записи в `state.json`. Команда только добавляет новый выход
в состояние, не поднимает туннель и не перезапускает Xray. Если ссылка не содержит
полного профиля, экспортируйте клиентский `.conf` и передайте путь в `--awg`.

## Подключение клиента к входу по AmneziaWG 3.1

Вход (UDP/443 на русском VPS) поднимается из состояния, а клиентский конфиг
выпускает команда `awg client`. Она меняет AWG-identity пользователя в
`state.json`, поэтому после неё нужен переприменение входа.

```bash
# 1. выпустить конфиг (пара ключей генерируется на сервере)
vpn-chain --state /etc/vpn-chain/state.json awg client <user> --out /root/<user>.conf
# 2. применить новый пир ко входу
vpn-chain --state /etc/vpn-chain/state.json awg apply
#    или systemctl restart vpn-chain-awg@awg-in.service
```

Файл пишется с правами 0600 (в нём приватный ключ клиента); без `--out` конфиг
печатается в stdout. Дальше — импорт в приложение AmneziaWG.

Что попадает в конфиг (из состояния, без ручных значений):

| Поле | Источник |
|---|---|
| `PrivateKey` | сгенерированная пара (или `--private-key`) |
| `Address` | `users[].awg_address` + маска `entrance.awg.subnet` |
| `DNS`, `MTU` | `--dns` (по умолчанию RU-резолвер 77.88.8.8), `entrance.awg.mtu` |
| `Jc/Jmin/Jmax/S1/S2/H1…` | `entrance.awg.obfuscation` байт-в-байт |
| `PublicKey` | выводится из `entrance.awg.private_key` (x25519) — сам приватный ключ входа наружу не уходит |
| `Endpoint` | `entrance.domain` : `entrance.awg.listen_port` |
| `AllowedIPs`, `PersistentKeepalive` | `--allowed-ips` (по умолчанию `0.0.0.0/0`), `--keepalive` (25) |

`AllowedIPs = 0.0.0.0/0` намеренно: весь трафик идёт в туннель, а разделение
«RU напрямую / заблокированное через выход» делает роутинг на входе (private,
RU-списки, пины, `bal-auto`).

### Если ключи генерирует клиент

Приложение AmneziaWG может создать пару само. Тогда публичный ключ приносит
клиент:

```bash
vpn-chain --state /etc/vpn-chain/state.json awg client <user> --public-key <base64-ключ-клиента>
```

Команда запишет ключ в состояние и напечатает **параметры входа** (PublicKey
сервера, endpoint, туннельный IP, MTU, DNS, обфускация) — их вводят в
приложение руками. Ни один приватный ключ при этом с сервера не уходит.

### Ротация и отзыв

Повторный `awg client <user>` без `--public-key` генерирует новую пару: старый
выданный конфиг перестаёт работать (это и есть отзыв устройства), новый пир
появляется после `awg apply`. Удаление пользователя (`m5-users-stats`) уберёт
его из setconf входа тем же путём.

## Команды

```
vpn-chain --state state.json awg apply              # поднять вход и выходы
vpn-chain --state state.json awg release            # снять всё
vpn-chain --state state.json awg release --name se  # снять один выход
vpn-chain --state state.json awg-setup awg-in       # настроить поднятый интерфейс
vpn-chain --state state.json awg client <user>      # выпустить подключение к входу
```

`awg apply` идемпотентен: существующий интерфейс не пересоздаётся, правила
пересоздаются (`del` перед `add`), nft-таблица — целиком. При сбое apply
откатывает только то, что создал сам, — уже живой интерфейс не удаляется.
`awg release` отсутствующего интерфейса ошибкой не считает.

## Юнит `vpn-chain-awg@`

Шаблон: `config/vpn-chain-awg@.service.tpl`.

```
ExecStart=amneziawg-go -f %i
ExecStartPost=vpn-chain --state /etc/vpn-chain/state.json awg-setup %i
```

`amneziawg-go` поднимает интерфейс, `awg-setup %i` применяет к нему конфиг из
состояния (`awg setconf`, `ip addr`, `ip link`, политика fwmark, nft-правила
входа для `awg-in`). Экземпляр `%i` — имя интерфейса: `awg-in` или `awg-<выход>`.

## Развёртывание AWG-входа на русском VPS (только по явной команде)

Локально проверено на моках; на входе шаги не выполнялись. Порядок:

1. `render` + apply и **diff до/после**: при настроенном `entrance.awg`
   изменений быть не должно (dokodemo-door `awg-tproxy` уже в конфиге); при
   ненастроенном — рендер убирает инбаунд 12345, это рестарт xray и обрыв
   сессий, согласуй окно.
2. Установить юнит: `install -m 644 config/vpn-chain-awg@.service.tpl
   /etc/systemd/system/vpn-chain-awg@.service` (копировать **без** суффикса
   `.tpl`!), `systemctl daemon-reload`.
3. firewall — **две разные дыры, обе закрыты** (проверено живьём 2026-12-29):
   ```bash
   ufw allow 443/udp comment 'vpn-chain AWG-вход'
   ```
   и правило в `/etc/ufw/before.rules` **до** строки
   `-A ufw-before-input -j ufw-not-local`:
   ```
   -A ufw-before-input -i awg-in -m mark --mark 0x1 -j ACCEPT
   ```
   Почему именно так:
   - ufw (iptables-цепочки, priority `filter`) зарегистрирован раньше нашей
     nft-цепочки на том же priority → её `meta mark 1 accept` не может отменить
     ufw-`DROP`: DROP более раннего члена хука прекращает обход;
   - TPROXY-пакет сохраняет исходное назначение (77.88.8.8:53, …), то есть
     `daddr` НЕ является локальным адресом машины, и цепочка `ufw-not-local`
     (`-m addrtype --dst-type LOCAL -j RETURN`, иначе лог+DROP) его дропает.
     `addrtype` смотрит на адрес, а не на маршрут, поэтому `ip route ... local`
     из таблицы 100 ему не аргумент;
   - правило `ufw allow from <подсеть>` (попадает в `ufw-user-input`) от этого
     НЕ спасает: `ufw-user-input` идёт ПОСЛЕ `ufw-not-local`. Проверка
     трассировкой (`meta nftrace set 1`) показала обрыв ровно там.
   `before.rules` — штатная точка расширения ufw: правило переживает
   `ufw reload` (проверено) и перезагрузку. Правило пропускает только
   помеченные tproxy-пакеты с `awg-in`; источник аутентифицирован
   handshake AmneziaWG + `allowed-ips` пира.
4. Поднять вход: `systemctl enable --now vpn-chain-awg@awg-in.service`
   (или `vpn-chain awg apply`). Должны появиться: интерфейс `awg-in`,
   слушатель `443/udp`, `ip route ... table 100`,
   `ip rule fwmark 0x1 lookup 100`, nft-таблица `vpn_chain`.
5. Проверить порядок правил счётчиками, а не схемой. Diagnostic-приём,
   которым это было найдено: временная nft-цепочка на каждом хуке
   (`prerouting`/`input`/`output` на priority -300/-150/0/150) с match по
   подсети входа + `meta nftrace set 1`, затем `nft monitor trace`. Она
   показывает и вердикты iptables-цепочек (`ip filter ufw-not-local rule ...
   (verdict drop)`), которых nft-схема не видно. Счётчики: `iptables -L
   ufw-before-input -v -n` (наше правило mark 0x1 должно расти) и
   `nft list chain inet vpn_chain prerouting`.
6. Проверить живьём: `awg show` (handshake ≠ «never», transfer растёт), затем
   с клиента DNS и HTTPS. Строки `[awg-tproxy -> ...]` видны в бегущем списке
   панели, detour'ы — в журнале xray при временно включённом `loglevel: info`
   (файл `/etc/vpn-chain/xray-log.json`, потом вернуть `warning`).

   Эталонный прогон 2026-12-29 (клиент-пробник на другом сервере,
   `awg-quick up` с `Table = 200` и `ip rule from <адрес клиента> lookup 200`,
   чтобы не трогать маршрутизацию самого сервера):

   | Проверка | Ожидаемо | Результат |
   |---|---|---|
   | handshake / обфускация 3.1 | установлен | `jc: 5`, transfer растёт |
   | DNS через туннель | ответ | 94 мс, реальные A-записи (`[awg-tproxy -> dns-out]`) |
   | HTTPS на RU-сайт | `direct` | HTTP 200, 0.21 с |
   | HTTPS на пин | закреплённый выход | `[awg-tproxy -> se-reality]` |
   | HTTPS на заблокированный | балancer | HTTP 200, 917 КБ за 1.2 с |
   | QUIC (udp/443) | `block` | ответов нет |

   НЕ проверяй петлёй на самом входе: клиентский адрес назначается локально на
   том же хосте, и пакет умирает как martian source (`IpInAddrErrors`) после
   `PREROUTING` — это артефакт теста, а не конфигурации.
7. Откат (выходы `awg-*` тронуты не будут):
   ```bash
   systemctl disable --now vpn-chain-awg@awg-in.service
   vpn-chain --state /etc/vpn-chain/state.json awg release --name awg-in
   ufw delete allow 443/udp
   ufw delete allow from <подсеть входа>/24
   ```

## Ограничения

- Нужны root/CAP_NET_ADMIN и `/dev/net/tun` — на деплое.
- `awg setconf` не принимает `Address`/`DNS`/`MTU` (семантика `awg-quick
  strip`): адрес и MTU назначаются через `ip addr`/`ip link`.
- Обфускация 3.1 переносится байт-в-байт; на выходах она общая и не
  ротируется.
- Установка бинарей и юнитов — M4; здесь только логика и шаблон.
