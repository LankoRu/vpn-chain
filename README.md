# vpn-chain

Сервис-прокси на русском VPS со сплит-роутингом: российские сайты — напрямую,
заблокированные в РФ — через зарубежные серверы с автоматическим перебором
протоколов (VLESS+Reality → VLESS+XHTTP → AmneziaWG 3.1). Произвольное число
выходов, строгие пины сайтов на выход, восстановительный автомат с ротацией
конфигураций.

**Статус:** вехи M1–M9 реализованы (состояние, рендер, списки, AWG, выходы,
перебор, восстановитель, CI, панель), работа идёт по OpenSpec
(spec-driven development).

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
вызывает `vpn-chain awg-setup %i`. Клиентское подключение к **входу** по
AmneziaWG 3.1 выпускает `vpn-chain awg client <user>` — готовый конфиг для
импорта в приложение (или параметры входа, если ключи генерирует клиент:
`--public-key`). Userspace-режим, марки, tproxy, выдача конфига и runbook
развёртывания входа описаны в [`docs/awg.md`](docs/awg.md).

## Перебор протоколов выходов (fallback)

`vpn-chain fallback run` — детерминированный перебор путей выхода по очереди
приоритета (`path_order` в состоянии): проба 64 КБ через тестовый SOCKS пути,
переключение после 3 неудач, возврат с backoff 90 с, фиксация выбора
override'ом балансировщика (`xray api bo`) без рестарта xray. Очередь,
критерии и откат — в [`docs/fallback.md`](docs/fallback.md).

## Управляющая панель входа (panel)

`vpn-chain panel serve` — веб-панель на русском входе: состояние каналов
(очередь путей, жив/мёртв по пробам, намерение перебора против фактического
override xray, трафик) и бегущий список подключений — куда ушёл каждый запрос
(`выход se · xhttp` / `напрямую` / `заблокирован`). История не хранится.
Интерфейс — серверный HTML + htmx (опрос фрагментов раз в 2 с, статика
впечатана в бинарь). Слушает только `127.0.0.1:8787`; доступ — SSH-туннель или
существующий HTTPS-vhost nginx с `auth_basic` под секретным путём. Единственное
управляющее действие — force пути (`exit force`). Источники, ротация access-лога
и грабли проверены на живом xray v26.11.9 — [`docs/panel.md`](docs/panel.md).

## Пользователи входа и подписки (users)

`vpn-chain user add/list/show/rename/enable/disable/remove/sub/token-reset` —
мульти-пользователи RU-входа (M5): у каждого свои Reality-UUID и AWG-пир с
отдельным адресом из подсети входа; переименование identity не меняет,
`disable` убирает учётку из живого конфига, сохраняя ключи, `remove` отзывает
всё. Без `--config` меняется только состояние — живой вход не перезапускается.
Персональная подписка (`/sub/<токен>`, раздаёт сервер панели, наружу — через
nginx-снаппет без `auth_basic`) содержит vless-ссылку с `flow` и параметры
AWG-входа; приватных ключей в выдаче нет. Учёт трафика не ведётся: «кто на
входе» — вкладки панели. Модель, команды, отзыв и грабли —
[`docs/users.md`](docs/users.md).

## Восстановитель выходов (recover)

`vpn-chain recover run` — детерминированная диагностика отказов
(заморозка протокола / бан IP / падение сервера), лестница ротации
chain-инбаундов через 3x-ui API с backoff и суточными лимитами, карантин и
уведомления. Диагноз без изменений: `recover run --once --dry-run`.
Детали — [`docs/recover.md`](docs/recover.md).

Подробности согласованного решения — в `openspec/config.yaml` (context).