# Design

## Context

M1: рендер emit'ит dokodemo tproxy-инбаунд (127.0.0.1:12345, followRedirect:true)
и freedom+sockopt.mark для AWG-путей выходов; state имеет Entrance (Reality),
User.awg_public_key, AwgPath (клиентский конфиг выхода). M3 — OS-сторона:
интерфейсы, setconf, ip rule/route, nft. Исследование M3 (scout) дало рецепт
tproxy и сборки amneziawg-go. Серверы не трогаем; команды мокаются.

## Goals / Non-Goals

**Goals:**
- Рабочие AWG-интерфейсы входа/выходов + маршрутизация + nft, проверяемые на моках.
- Генерация конфигов, CLI awg apply/release, юнит-шаблон.

**Non-Goals:**
- Установка бинарей/юнитов (M4), provision (M6), recover (M7).
- Реальный запуск против серверов (деплой отдельно).

## Decisions

### D1. Userspace amneziawg-go, без модуля ядра

Подтверждено пользователем. Интерфейсы создаёт `amneziawg-go -f <iface>`
(TUN, kernel-visible → nft работает). Сборка static CGO_ENABLED=0 Go 1.25
(бинарь ставит M4). На выходах kernel AWG через 3x-ui не трогаем.

### D2. Имена интерфейсов, марки, таблицы

- Вход: `awg-in` (подсеть из state, например 10.9.0.0/24; listen UDP/443).
- Выходы: `awg-<name>` (клиентский конфиг из AwgPath).
- tproxy: mark 1, таблица 100 (`local default dev lo`), зарезервированы 1-2.
- Выходы: fwmark с 0x100 (M1), таблица = fwmark (или 0x100+index), default dev awg-<name>.
- Марка tproxy НЕ совпадает с fwmark выхода (петля) — инвариант M1.

### D3. Генерация конфигов (семантика awg-quick strip)

- Серверный вход: [Interface] PrivateKey/ListenPort + обфускация; [Peer] на
  юзера PublicKey/AllowedIPs=ip/32. Address/DNS/MTU — отдельно (ip addr), не в setconf.
- Клиент выхода: из AwgPath (PrivateKey, обфускация; Peer PublicKey/Endpoint/
  AllowedIPs/PersistentKeepalive). setconf = strip(Address/DNS/MTU/Table/PreUp/…).
- Обфускация 3.1 байт-в-байт (BTreeMap из M1 парсера).

### D4. CommandRunner-абстракция

Трейт `CommandRunner` (run(program, args) -> Output) + системная реализация
(std::process::Command) + мок для тестов. Движок awg строит последовательности
команд (amneziawg-go/awg/ip/nft) через раннер → тесты проверяют порядок/аргументы
без реальных интерфейсов (macOS не создаёт TUN). Аналог Fetcher/ConfigValidator M1/M2.

### D5. nft-правила

- tproxy: `iifname awg-in meta l4proto {tcp,udp} tproxy to 127.0.0.1:12345 meta mark set 1`.
- ОБЯЗАТЕЛЬНО `input ... meta mark 1 accept` (иначе TPROXY dport≠443 дропаются, #7396).
- ip rule fwmark 1 lookup 100; ip route add local default dev lo table 100.
- Выходы: ip rule fwmark <mark> lookup <table>; ip route default dev awg-<name> table <table>.
- DNS-перехват tcp+udp уже в рендере M1; nft только доставляет в xray.
- Правила идемпотентны (flush своей таблицы/цепочки перед добавлением, или -check).

### D6. CLI + юнит

- `vpn-chain awg apply [--state]` — поднять entrance + все exit-интерфейсы + nft;
  `awg release [--state] [--name]` — снять. Идемпотентно.
- Шаблон `config/vpn-chain-awg@.service.tpl`: ExecStart=amneziawg-go -f %i,
  ExecStartPost=vpn-chain awg-setup %i (или apply). Установка — M4.
- ponytail: переиспользовать state/apply-подход, без лишних абстракций; раннер —
  единственная новая абстракция (ради моков).

## Risks / Trade-offs

- Реальные интерфейсы не проверить на macOS → только мок-последовательности;
  e2e на деплое (M4). Риск: расхождение мок-команд с реальным поведением ip/nft.
- nft идемпотентность: flush своей цепочки безопасен, чужие правила не трогать.
- amneziawg-go требует root/CAP_NET_ADMIN и /dev/net/tun — на деплое.
- Подсеть входа и IP пиров должны быть уникальны/в подсети — валидация state.