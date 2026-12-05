# list-updates Specification

## Purpose

Загрузка, валидация и атомарное обновление списков заблокированных ресурсов и
RU-сегмента из доверенных источников, плюс geodata для xray, со свежестью и
сохранением рабочих данных при сбое.

## Requirements

### Requirement: Доверенные источники

Загрузчик SHALL получать списки только из доверенных источников: antifilter.download
(ip.lst, subnet.lst), community.antifilter.download (community.lst, domains.lst),
itdoginfo/allow-domains (inside-raw → blocked, outside-raw → RU, Services/*) и
Loyalsoldier geosite.dat/geoip.dat. Семантика itdoginfo SHALL соблюдаться:
inside — заблокированные (туннель), outside — RU-сервисы с геоблоком (напрямую).

#### Scenario: inside уходит в blocked, outside в RU

- **WHEN** загружены списки itdoginfo inside-raw и outside-raw
- **THEN** inside-домены попадают в blocked_domains, outside-домены — в ru_domains

### Requirement: Валидация и пороги

Загруженные данные SHALL валидироваться: корректность CIDR и доменов, минимальные
пороги числа записей на источник. Данные, не прошедшие валидацию, SHALL NOT
применяться.

#### Scenario: Аномально пустой источник отклоняется

- **WHEN** источник вернул число записей ниже минимального порога
- **THEN** загрузка этого источника считается сбоем, его данные не применяются

### Requirement: Атомарное сохранение и свежесть

Валидные списки SHALL атомарно записываться в `lists.json` (контракт M1:
blocked_domains/blocked_subnets/ru_domains/ru_subnets) вместе с `meta.json`
(время обновления, счётчики, источники). Запись SHALL быть атомарной (temp+rename).

#### Scenario: Обновление пишет lists.json и meta.json

- **WHEN** загрузка и валидация успешны
- **THEN** lists.json и meta.json атомарно обновляются, meta отражает время и счётчики

### Requirement: Отказоустойчивость

При сбое загрузки или валидации SHALL сохраняться предыдущие рабочие списки;
команда SHALL возвращать понятную ошибку и SHALL NOT повреждать существующие
lists.json/meta.json.

#### Scenario: Сбой сети сохраняет старые списки

- **WHEN** загрузка источника завершилась ошибкой
- **THEN** существующие lists.json/meta.json не изменяются, возвращается ошибка

### Requirement: Geodata для xray

Загрузчик SHALL скачивать geosite.dat и geoip.dat (Loyalsoldier) в каталог ассетов
xray и SHALL проверять их целостность (sha256). Непроверенные файлы SHALL NOT
подменять рабочие.

#### Scenario: geodata с неверной sha256 не применяется

- **WHEN** скачанный geosite.dat не проходит проверку sha256
- **THEN** рабочий geosite.dat не заменяется, возвращается ошибка

### Requirement: Команда обновления

CLI SHALL предоставлять команду `update`, выполняющую загрузку → валидацию →
запись списков/geodata → рендер → apply. При сбое загрузки команда SHALL NOT
применять невалидный конфиг.

#### Scenario: update применяет свежие списки

- **WHEN** выполнена команда update и загрузка успешна
- **THEN** списки обновлены и конфиг перерендерен/применён через конвейер M1
