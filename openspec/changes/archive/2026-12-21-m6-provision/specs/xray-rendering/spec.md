# Spec Delta

## ADDED Requirements

### Requirement: XHTTP-путь поверх Reality

Рендер XHTTP-outbound SHALL использовать `security=reality` с
`realitySettings` (serverName, publicKey, shortId, fingerprint), если у
`XhttpPath` задан public_key. Для прежнего формата (public_key не задан)
рендер SHALL сохранять `security=tls` с `tlsSettings`.

#### Scenario: XHTTP-over-Reality outbound

- **WHEN** у выхода XHTTP-путь с public_key Reality
- **THEN** outbound содержит security=reality и realitySettings, без tlsSettings

#### Scenario: Прежний TLS-формат сохранён

- **WHEN** у XHTTP-пути public_key не задан
- **THEN** outbound содержит security=tls и tlsSettings
