# Spec Delta

## ADDED Requirements

### Requirement: Передача диапазона PersistentKeepalive

Генератор конфигурации выхода SHALL передавать диапазон `PersistentKeepalive` в `awg setconf` в форме `min-max`. Существующие состояния с одним числом SHALL использовать прежнюю форму.

#### Scenario: Диапазон в setconf

- **WHEN** AWG-выход содержит диапазон `25-35`
- **THEN** конфигурация для `awg setconf` содержит `PersistentKeepalive = 25-35`
