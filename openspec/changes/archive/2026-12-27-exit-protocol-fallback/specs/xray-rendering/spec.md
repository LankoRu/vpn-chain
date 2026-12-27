# Spec Delta

## MODIFIED Requirements

### Requirement: Балансировка путей

Для каждого выхода SHALL рендериться balancer по его путям с fallbackTag;
глобальный bal-auto SHALL объединять пути всех выходов с fallback на direct.
Пути выхода SHALL включать reality, xhttp и awg (freedom + sockopt.mark) по
наличию. Управление выбором пути через API (override балансировщика) SHALL
быть доступно без перезапуска xray; выбор по умолчанию и при отсутствии
override SHALL соответствовать очереди приоритета путей выхода, а не только
leastPing.

#### Scenario: Глобальный balancer с fallback

- **WHEN** все пути всех выходов недоступны
- **THEN** bal-auto использует fallback на direct

#### Scenario: API маршрутизации включён

- **WHEN** рендерится конфиг xray
- **THEN** в api.services присутствует RoutingService, а тег api доступен локально

## ADDED Requirements

### Requirement: Учёт очереди приоритета в рендере

При рендере конфига xray SHALL сохраняться упорядоченный приоритет путей
выхода для контроллера перебора; при заданном force выбор в конфиге SHALL
ограничиваться разрешённым протоколом. Тег выхода SHALL позволять однозначно
сопоставить балансировщик выхода и его пути.

#### Scenario: Force отражается в рендере

- **WHEN** у выхода задан force = reality
- **THEN** селектор балансировщика выхода содержит только reality-путь
