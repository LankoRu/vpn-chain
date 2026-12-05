# Списки блокировок и geodata (M2)

Загрузчик `vpn-chain update` собирает списки из публичных доверенных источников,
валидирует их, атомарно сохраняет и перерендеривает конфиг xray. Серверные
реквизиты в источниках отсутствуют.

## Источники и семантика

| Источник | Формат | Куда |
|---|---|---|
| `antifilter.download/list/ip.lst` | IP (по одному на строку) | `blocked_subnets` (`/32`, `/128`) |
| `antifilter.download/list/subnet.lst` | CIDR | `blocked_subnets` |
| `community.antifilter.download/list/community.lst` | CIDR | `blocked_subnets` |
| `community.antifilter.download/list/domains.lst` | домены | `blocked_domains` |
| itdoginfo `Russia/inside-raw.lst` | домены | `blocked_domains` (заблокировано → туннель) |
| itdoginfo `Russia/outside-raw.lst` | домены | `ru_domains` (геоблок → напрямую) |
| itdoginfo `Services/*.lst` | домены | `blocked_domains` |
| Loyalsoldier `geosite.dat`, `geoip.dat` + `.sha256sum` | ассеты xray | каталог ассетов |

Семантика itdoginfo: `inside` — заблокированные в РФ (через цепочку),
`outside` — российские сервисы с геоблоком (напрямую). Перепутать нельзя.

## Валидация и пороги

Каждый источник проверяется отдельно: некорректный CIDR/домен — ошибка с
номером строки; число записей ниже порога — сбой источника. Пороги — константы
`src/lists.rs`:

- `ip.lst` ≥ 10000, `subnet.lst` ≥ 10, `community.lst` ≥ 100;
- `domains.lst` ≥ 100, `inside-raw` ≥ 100, `outside-raw` ≥ 10;
- каждый `Services/*.lst` ≥ 1.

Сначала скачиваются и проверяются ВСЕ источники, затем выполняется запись. При
любом сбое прежние `lists.json`/`meta.json` не меняются, команда завершается
ошибкой и конфиг не применяется.

## Файлы

- `lists.json` — контракт `render::Lists` (`blocked_domains`, `blocked_subnets`,
  `ru_domains`, `ru_subnets`), пишется атомарно (temp+rename).
- `meta.json` рядом с `lists.json` — `updated_at` (RFC3339 UTC), счётчики и
  `name`/`url`/`records` по каждому источнику.
- geodata: файлы заменяются атомарно только после совпадения sha256.

## Команда

```
vpn-chain --state /etc/vpn-chain/state.json update \
  --lists-path /etc/vpn-chain/lists.json \
  --assets-dir /usr/local/share/xray \
  --config /etc/vpn-chain/xray.json \
  --unit xray --xray /usr/local/bin/xray
```

Порядок: загрузка → валидация → запись списков/geodata → рендер → валидация
конфига (`xray run -test`) → атомарная замена → рестарт. Шаблоны ежедневного
запуска: `config/vpn-chain-lists.service.tpl` и `.timer.tpl` (`OnCalendar=daily`,
`Persistent=true`); установка юнитов — веха M4.
