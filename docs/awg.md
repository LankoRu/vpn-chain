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

## Команды

```
vpn-chain --state state.json awg apply              # поднять вход и выходы
vpn-chain --state state.json awg release            # снять всё
vpn-chain --state state.json awg release --name se  # снять один выход
vpn-chain --state state.json awg-setup awg-in       # настроить поднятый интерфейс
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

## Ограничения

- Нужны root/CAP_NET_ADMIN и `/dev/net/tun` — на деплое.
- `awg setconf` не принимает `Address`/`DNS`/`MTU` (семантика `awg-quick
  strip`): адрес и MTU назначаются через `ip addr`/`ip link`.
- Обфускация 3.1 переносится байт-в-байт; на выходах она общая и не
  ротируется.
- Установка бинарей и юнитов — M4; здесь только логика и шаблон.
