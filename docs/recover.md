# Восстановитель выходов (recover, M7)

Детерминированный демон `vpn-chain recover`: диагностирует отказы выходов и
аккуратно чинит их ротацией **выделенных chain-инбаундов** (пользовательские
пути на выходах не трогаются). Без LLM и случайных решений; включается только
по явному решению оператора.

## Состояния выхода

`HEALTHY → DEGRADED → DEAD → QUARANTINE` — в `recover.json` (0600, атомарно).

## Диагностика (один цикл = один проход по выходам)

1. **Локальный интернет** (проба напрямую) — нет: цикл пропускается
   (`NETWORK_DOWN`), ничего не ротируем.
2. По каждому пути выхода: **64КБ-проба** (данные идут?) и **малая проба**
   (рукопожатие проходит?) через тестовые SOCKS (`fallback`-модуль); для
   AWG-пути — `awg show latest-handshake`.
3. `handshake=ok, data=fail` → **PROTOCOL_BLOCK** (заморозка протокола/SNI).
4._handshake=fail по всем путям → **SSH** до выхода; если SSH жив или выход
   проверяется **через другой живой выход** (`public_urls`): доступен снаружи,
   но не из РФ → **IP_BAN**; недоступен нигде → **SERVER_DOWN**.

Действие начинается, только если диагноз «плохо» повторился 2 цикла подряд
(защита от единичного дерганья).

## Лестница ротации (только PROTOCOL_BLOCK)

| Шаг | Что делает (панель 3x-ui выхода, API через SSH) |
|---|---|
| L1 `reality-sni` | новый SNI-донор из пула в chain-reality; state RU обновляется (server_name), render+restart |
| L2 `xhttp-path` | новый случайный path chain-xhttp (если инбаунд есть) |
| L3 `reality-rekey` | свежая пара x25519 + shortId chain-reality; pbk/sid в state |
| L4 `quarantine` | лестница исчерпана — карантин 30–60 мин, тишина |

Лимиты: **backoff ≥15 мин** между шагами, **≤6 шагов/сутки** на выход,
HEALTHY-выход не трогается никогда; при IP_BAN/SERVER_DOWN ротации нет
(шуметь на забаненном IP бессмысленно) — сразу карантин с редким пересмотром.
После каждого шага — замкнутая петля: state → render (`xray -test` →
замена → рестарт юнита) → следующая проба; успех → `HEALTHY` и сброс
счётчиков эпизода.

## Конфигурация `recover.json`

```json
{
  "exits": { "...": { "state": "healthy", "since": 0 } },
  "ssh_hosts": { "se": "root@<хост-выхода>" },
  "public_urls": { "se": "https://<домен-выхода>/" },
  "notify": { "bot_token": "...", "chat_id": "..." }
}
```

Секреты живут только в этом файле 0600 на сервере. `notify` опционален:
Telegram-уведомления уходят через первый живой SOCKS-выход и **не блокируют**
лестницу при ошибках.

## Команды

```bash
vpn-chain recover run --once --dry-run   # диагноз и план, ноль изменений
vpn-chain recover run                    # демон (юнит vpn-chain-recover)
vpn-chain recover status                 # содержимое recover.json
vpn-chain recover pause | resume         # пауза (файл recover.pause)
```

## Порядок включения на сервере

1. `recover run --once --dry-run` — проверить диагноз существующих выходов.
2. Заполнить `ssh_hosts`/`public_urls` (и `notify`, нужен).
3. `recover run --once` (без ротаций убедится, что persist/render работают).
4. Установить `vpn-chain-recover.service`, `systemctl enable --now`,
   `journalctl -u vpn-chain-recover -f`.
Откат — `recover pause` или `disable --now` юнита; state/конфиги не меняются.
