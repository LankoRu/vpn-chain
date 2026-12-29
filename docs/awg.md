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
3. firewall (ufw = iptables, цепочки на priority `filter`, зарегистрированы
   раньше нашей nft-цепочки → её `accept` не переопределяет ufw-`DROP`):
   ```bash
   ufw allow 443/udp comment 'vpn-chain AWG-вход'
   ufw allow from <подсеть входа>/24 comment 'vpn-chain AWG-туннель'
   ```
   Второе правило обязательно: TPROXY-пакеты из туннеля идут с **исходным**
   dport (53, 80, 443, …), а не 12345, и без разрешения подсети входа
   попадают под `default deny incoming`. Разрешение по подсети не открывает
   вход снаружи: адреса из неё приходят только с интерфейса `awg-in`.
4. Поднять вход: `systemctl enable --now vpn-chain-awg@awg-in.service`
   (или `vpn-chain awg apply`). Должны появиться: интерфейс `awg-in`,
   слушатель `443/udp`, `ip route ... table 100`,
   `ip rule fwmark 0x1 lookup 100`, nft-таблица `vpn_chain`.
5. Проверить порядок правил счётчиками, а не схемой: наша цепочка `input` в
   таблице `vpn_chain` стоит на priority `filter` (0) — том же, что и
   ufw-фильтр, но зарегистрирована позже, поэтому ufw-`DROP` для неё
   решающий, а собственный `meta mark 1 accept` от дропа не спасает. После
   подключения клиента смотри `nft list chain inet vpn_chain input`
   (прероутинг должен набирать пакеты) и счётчики `iptables -L INPUT -v -n`
   (правило подсети входа должно расти, а не `ufw-reject-input`).
6. Проверить живьём: `awg show` (handshake ≠ «never», transfer растёт),
   `ping <адрес входа в подсети>` с клиента, затем запрос к заблокированному
   сайту (ожидание — через выход) и к RU-сайту (ожидание — напрямую). Строки
   `[awg-tproxy -> ...]` видны в бегущем списке панели.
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
