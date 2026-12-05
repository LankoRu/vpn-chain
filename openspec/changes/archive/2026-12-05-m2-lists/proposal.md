# Proposal

## Why

Ядро (M1) рендерит роутинг из состояния и списков, но сами списки пока подаются
вручную (`render --lists`). Для рабочего сплита нужны актуальные данные о
заблокированных в РФ ресурсах и RU-сегменте из доверенных источников, обновляемые
автоматически. M2 добавляет загрузчик списков с валидацией, атомарным
сохранением и ежедневным обновлением, стыкующийся с готовым контрактом `Lists`.

## What Changes

- Новый модуль загрузки списков: источники antifilter.download (ip.lst,
  subnet.lst), community.antifilter.download (community.lst, domains.lst),
  itdoginfo/allow-domains (inside-raw → blocked, outside-raw → RU, Services/*),
  Loyalsoldier geosite.dat/geoip.dat (category-ru, geoip:ru).
- HTTP-загрузка (ureq+rustls), парсинг raw-списков (CIDR/домены), валидация
  (пороги минимального числа записей, корректность CIDR/доменов), сборка `Lists`.
- Атомарная запись `lists.json` (контракт M1) + `meta.json` (свежесть, счётчики,
  источники); при сбое загрузки/валидации остаются старые списки.
- Загрузка geosite.dat/geoip.dat в каталог ассетов xray + проверка sha256.
- CLI-команда `update`: загрузка → валидация → запись списков/geodata → рендер → apply.
- Шаблоны systemd `vpn-chain-lists.service`/`.timer` (daily); установка юнитов — M4.
- Тесты: фикстуры, парсинг, пороги, failure-keeps-old, атомарность, meta (HTTP мокается).
- Серверных шагов нет: загрузка с публичных источников, всё локально.

## Capabilities

### New Capabilities

- `list-updates`: загрузка, валидация и атомарное обновление списков блокировок
  и RU-сегмента из доверенных источников, geodata для xray, свежесть и отказоустойчивость.

### Modified Capabilities

(нет — M1 specs не меняются, контракт Lists уже существует)

## Impact

- Новые файлы: `src/lists.rs`, тесты/фикстуры, `config/vpn-chain-lists.{service,timer}.tpl`.
- Новые крейты: ureq (rustls), sha2. HTTP-клиент появляется здесь (в M1 не было).
- Потребляет готовый `render::Lists` и `apply`-конвейер M1; CLI расширяется `update`.
- Источники — публичные (antifilter/itdoginfo/Loyalsoldier), без реквизитов серверов.
- Серверы не затрагиваются; деплой/установка юнитов — отдельные команды (M4).

## Out of scope

- Установка systemd-юнитов и установщик (M4); AWG-обвязка (M3).
- CLI юзеров/статистика (M5), provision (M6), recover (M7), CI/CD.
- Любые изменения на серверах, деплой, push в origin.