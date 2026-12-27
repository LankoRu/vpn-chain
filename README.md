# vpn-chain

Сервис-прокси на русском VPS со сплит-роутингом: российские сайты — напрямую,
заблокированные в РФ — через зарубежные серверы с автоматическим перебором
протоколов (VLESS+Reality → VLESS+XHTTP → AmneziaWG 3.1). Произвольное число
выходов, строгие пины сайтов на выход, восстановительный автомат с ротацией
конфигураций.

**Статус:** исследование и согласование завершены, реализация не начата.
Работа идёт по OpenSpec (spec-driven development).

Репозиторий: [github.com/LankoRu/vpn-chain](https://github.com/LankoRu/vpn-chain).
Стек: **Rust** (единый статический бинарь `vpn-chain`), bash-установщик,
Xray v26.11.9, amneziawg-go (AWG 3.1 userspace), nginx, systemd.

## Как работать с проектом

- Контекст и ограничения: `openspec/config.yaml`, инструкции агентам: `AGENTS.md`.
- Новый план: `/openspec-propose "описание"` → review → `/openspec-apply-change`
  (реализация только по явной команде) → `/openspec-verify-change` →
  `/openspec-archive-change`.
- CLI: `openspec list`, `openspec view`, `openspec validate`, `openspec doctor`.

## Архитектура (кратко)

```
клиенты (РФ) ──VLESS+XHTTP+TLS──> RU VPS :443 (домен + LE-серт, заглушка)
                                  ├─ RU-сайты/IP ──────────────> напрямую
                                  ├─ пины / antifilter-списки ─> balancer (leastPing)
                                  │     проба 64КБ каждые ~30с (ловит заморозку 16КБ)
                                  └─ N выходов × 3 пути:
                                     Reality (TCP) / XHTTP (TCP) / AWG 3.1 (UDP)
                                     → зарубежный VPS → интернет (вход ≠ выход)
```

## Списки и geodata

`vpn-chain update` загружает списки antifilter/community.antifilter, itdoginfo и
Loyalsoldier, валидирует их по порогам, атомарно пишет `lists.json`/`meta.json`
и перерендеривает конфиг. Источники, семантика inside/outside, пороги и
отказоустойчивость описаны в [`docs/lists.md`](docs/lists.md).

## AWG-туннели (userspace)

`vpn-chain awg apply` поднимает AWG-вход (`awg-in`) и выходы (`awg-<имя>`) через
userspace `amneziawg-go`, настраивает маршрутизацию по fwmark и nft-правила
tproxy; `awg release` снимает их. Юнит `vpn-chain-awg@` поднимает интерфейс и
вызывает `vpn-chain awg-setup %i`. Userspace-режим, марки, tproxy и ограничения
описаны в [`docs/awg.md`](docs/awg.md).

## Перебор протоколов выходов (fallback)

`vpn-chain fallback run` — детерминированный перебор путей выхода по очереди
приоритета (`path_order` в состоянии): проба 64 КБ через тестовый SOCKS пути,
переключение после 3 неудач, возврат с backoff 90 с, фиксация выбора
override'ом балансировщика (`xray api bo`) без рестарта xray. Очередь,
критерии и откат — в [`docs/fallback.md`](docs/fallback.md).

## Восстановитель выходов (recover)

`vpn-chain recover run` — детерминированная диагностика отказов
(заморозка протокола / бан IP / падение сервера), лестница ротации
chain-инбаундов через 3x-ui API с backoff и суточными лимитами, карантин и
уведомления. Диагноз без изменений: `recover run --once --dry-run`.
Детали — [`docs/recover.md`](docs/recover.md).

Подробности согласованного решения — в `openspec/config.yaml` (context).