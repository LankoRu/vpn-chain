# Tasks

Реализация M2 (списки). Все шаги локальные, серверы не затрагиваются.
Каждая задача — со способом проверки. Порядок — по зависимостям.

## 1. Каркас загрузчика

- [x] 1.1 Добавить крейты ureq (rustls), sha2; трейт `Fetcher` (url→bytes) + реализация на ureq и мок для тестов. Проверка: cargo build/test, мок-тест Fetcher.
- [x] 1.2 Конфигурация источников (URL antifilter/community/itdoginfo/Loyalsoldier) + маппинг в blocked/ru. Проверка: юнит-тест состава источников.

## 2. Парсинг и сборка Lists

- [x] 2.1 Парсинг CIDR-списков (ip.lst/subnet.lst/community.lst) с комментариями/пустыми строками → IpNet. Проверка: тесты на фикстурах, невалидный CIDR отклоняется.
- [x] 2.2 Парсинг доменных списков (domains.lst/#BEGIN, inside-raw/outside-raw/Services) → домены. Проверка: тесты, inside→blocked, outside→ru.
- [x] 2.3 Сборка `render::Lists` из источников. Проверка: тест сборки на фикстурах.

## 3. Валидация, атомарность, meta

- [x] 3.1 Валидация: корректность CIDR/доменов + минимальные пороги на источник. Проверка: тест — источник ниже порога = сбой.
- [x] 3.2 Атомарная запись lists.json + meta.json (temp+rename); при сбое старые сохраняются. Проверка: тесты failure-keeps-old, атомарность, meta-счётчики.

## 4. Geodata

- [x] 4.1 Загрузка geosite.dat/geoip.dat + .sha256sum, проверка sha256, атомарная замена в ассетах xray. Проверка: тесты sha256-позитив/негатив (мок Fetcher).

## 5. CLI update

- [x] 5.1 Команда `update` (флаги lists-path/assets-dir/state/config/unit): загрузка→валидация→запись→render→apply. Проверка: тесты на temp-state с мок-Fetcher, сбой не применяет конфиг.

## 6. Юниты и документация

- [x] 6.1 Шаблоны config/vpn-chain-lists.service (oneshot) и .timer (daily, Persistent). Проверка: systemd-analyze verify (если доступен) или ревью шаблонов.
- [x] 6.2 Документация: источники/семантика/пороги в README или docs. Проверка: ревью.

## 7. Интеграция

- [x] 7.1 Локальная реальная загрузка (smoke, вне юнит-тестов): скачать источники, собрать lists.json, прогнать xray run -test с реальными объёмами (VPN_CHAIN_XRAY_BIN). Проверка: конфиг валиден, списки непустые.
- [x] 7.2 Полный прогон cargo test + clippy --all-targets -D warnings + fmt. Проверка: всё зелёное.