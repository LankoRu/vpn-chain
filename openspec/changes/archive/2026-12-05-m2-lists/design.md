# Design

## Context

M1 готов: `render::Lists` (blocked_domains/blocked_subnets/ru_domains/ru_subnets),
`load_lists` читает JSON, `apply`-конвейер атомарен. M2 добавляет загрузчик,
стыкующийся с этим контрактом. Источники и семантика проверены исследованием
(2026-11-28). Серверная обвязка (установка юнитов) — M4.

## Goals / Non-Goals

**Goals:**
- Надёжная загрузка/валидация/атомарное обновление списков и geodata.
- CLI `update` и daily-timer (шаблоны).

**Non-Goals:**
- Установка юнитов/установщик (M4), AWG (M3), юзеры/статистика (M5).
- Рантайм-проверка балансировки (это xray, не загрузчик).

## Decisions

### D1. Источники и маппинг в Lists

- antifilter.download/list/ip.lst (≈36k IP) + subnet.lst (подсети) → blocked_subnets.
- community.antifilter.download/list/community.lst (CIDR) → blocked_subnets;
  domains.lst (домены, формат с комментариями/#BEGIN) → blocked_domains.
- itdoginfo Russia/inside-raw.lst → blocked_domains; outside-raw.lst → ru_domains;
  Services/*.lst (youtube/meta/twitter/telegram/discord/tiktok/google_ai…) → blocked_domains.
- Loyalsoldier geosite.dat/geoip.dat → ассеты xray (geosite:category-ru, geoip:ru
  использует сам xray, загрузчик только качает+проверяет).
- RU-домены/подсети дополнительно: geosite:category-ru остаётся ссылкой в рендере;
  явные ru_domains/ru_subnets из outside + при необходимости geoip:ru-выгрузка.

### D2. Валидация и пороги

- CIDR парсится ipnet; домены — непустые, без пробелов, базовая sanity.
- Минимальные пороги на источник (защита от пустого/обрезанного ответа):
  ip.lst ≥ 10000, subnet.lst ≥ 10, community.lst ≥ 100, domains.lst ≥ 100,
  inside-raw ≥ 100, outside-raw ≥ 10. Пороги конфигурируемы/константы.
- Источник ниже порога → сбой этого источника; поведение — сохранить старые
  списки целиком (не применять частичные), понятная ошибка.

### D3. Атомарность и meta

- lists.json и meta.json пишутся temp+rename (переиспользовать подход apply.rs).
- meta.json: updated_at (RFC3339), per-source counts, url/last-modified/etag.
- Свежесть читается CLI status (M5) из meta.

### D4. Geodata + sha256

- Качать geosite.dat/geoip.dat и .sha256sum из Loyalsoldier release; сверять sha256
  (крейт sha2). Только прошедшие проверку файлы заменяют рабочие (атомарно).

### D5. CLI update + timer

- `vpn-chain update [--lists-path] [--assets-dir] [--state] [--config] [--unit]`:
  загрузка → валидация → запись lists.json/geodata → render → apply.
- Шаблоны config/vpn-chain-lists.service (oneshot, ExecStart=vpn-chain update) и
  .timer (OnCalendar=daily, Persistent=true). Установка — M4.

### D6. Крейты и тестируемость

- ureq (rustls) для HTTP, sha2 для хешей. Загрузка абстрагируется трейтом
  `Fetcher` (url → bytes), чтобы тесты мокали сеть без реальных запросов.
- Тесты: фикстуры mini-списков, парсинг, пороги, failure-keeps-old, атомарность,
  meta, sha256-негатив. Реальная загрузка — локальная проверка вне юнит-тестов.

## Risks / Trade-offs

- Форматы источников могут меняться → парсеры терпимы к комментариям/пустым строкам,
  пороги ловят деградацию; при сбое — старые списки.
- Большие списки (36k+ IP) → рендер и xray -test должны выдерживать (M1 проверял
  матрицу; M2 добавляет кейс с реальными объёмами).
- Сеть в юнит-тестах запрещена → только мок Fetcher; реальная загрузка отдельно.
- geosite/geoip версии Loyalsoldier меняются daily → sha256 из того же release.