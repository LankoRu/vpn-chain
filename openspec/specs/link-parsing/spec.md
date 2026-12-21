# link-parsing Specification

## Purpose

Импорт параметров подключения из ссылок `vless://`, `vpn://` и конфигов
AmneziaWG в нормализованное представление путей выхода, с сохранением
параметров обфускации и понятной обработкой ошибок.

## Requirements

### Requirement: Парсинг vless:// (Reality)

Парсер SHALL разбирать ссылку `vless://` с security=reality в нормализованный
путь: адрес, порт, uuid, serverName (SNI), publicKey, shortId, fingerprint,
flow (при наличии). Отсутствующие обязательные поля SHALL приводить к ошибке.

#### Scenario: Разбор Reality-ссылки

- **WHEN** подаётся корректная vless://-ссылка с reality
- **THEN** извлекаются адрес, порт, uuid, SNI, publicKey, shortId, fingerprint

### Requirement: Парсинг vless:// (XHTTP)

Парсер SHALL разбирать ссылку `vless://` с network=xhttp, извлекая параметры
транспорта (path, mode, host) вместе с параметрами безопасности: прежний
XHTTP поверх TLS (`security=tls` или параметр отсутствует) и XHTTP поверх
Reality (`security=reality`, обязательный `pbk`, опциональный `sid`). Явное
неподдерживаемое значение `security` SHALL отклоняться с понятной ошибкой.

#### Scenario: Разбор XHTTP-ссылки

- **WHEN** подаётся vless://-ссылка с network=xhttp
- **THEN** извлекаются path, mode и параметры безопасности пути

#### Scenario: Разбор XHTTP поверх Reality

- **WHEN** подаётся ссылка с network=xhttp, security=reality и pbk/sid
- **THEN** путь содержит public_key Reality и short_id, а без pbk возвращается понятная ошибка

### Requirement: Парсинг AmneziaWG-конфига

Парсер SHALL разбирать `.conf` AmneziaWG, сохраняя параметры обфускации 3.1
(Jc, Jmin, Jmax, S1–S4, H1–H4, I1, HeaderProtectionKey и прочие) байт-в-байт.
Поля Address, DNS, MTU SHALL отделяться от параметров, передаваемых в setconf.

#### Scenario: Сохранение обфускации 3.1

- **WHEN** подаётся AWG-конфиг с параметрами 3.1
- **THEN** параметры обфускации сохраняются без изменений, а Address/DNS/MTU не попадают в setconf

### Requirement: Декодирование vpn://

Парсер SHALL декодировать ссылку `vpn://` (base64url) в конфиг AmneziaWG и
далее обрабатывать её как AWG-конфиг.

#### Scenario: Декодирование vpn://

- **WHEN** подаётся корректная vpn://-ссылка
- **THEN** она декодируется в AWG-конфиг и разбирается по правилам AWG

### Requirement: Обработка ошибок парсинга

Некорректный вход SHALL приводить к понятной ошибке без частичного изменения
состояния. Парсер SHALL NOT молча принимать заведомо неполные параметры пути.

#### Scenario: Некорректная ссылка

- **WHEN** подаётся ссылка без обязательного поля (например, без publicKey для reality)
- **THEN** возвращается понятная ошибка, состояние не изменяется
