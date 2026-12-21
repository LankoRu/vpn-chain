# Spec Delta

## MODIFIED Requirements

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
