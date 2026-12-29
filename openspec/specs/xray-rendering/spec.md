# xray-rendering Specification

## Purpose

Детерминированная генерация xray-конфига из состояния и списков: инбаунды
двух входов, outbound'ы путей выхода, балансировка, пробы, порядок роутинга,
блок QUIC, DNS и RU-егресс со второго IP.

## Requirements

### Requirement: Детерминированный рендер

Рендер SHALL быть детерминированным: одинаковые состояние и списки SHALL
давать идентичный xray-конфиг. Рендер SHALL NOT обращаться к сети.

#### Scenario: Повторный рендер идентичен

- **WHEN** рендер выполняется дважды с одинаковыми состоянием и списками
- **THEN** результаты побайтово идентичны

### Requirement: Инбаунды двух входов

Конфиг SHALL содержать reality-инбаунд (TCP/443, self-steal: dest на локальный
сайт-прикрытие, serverNames = [домен]) и общий роутинг. Dokodemo-door инбаунд с
tproxy для перехвата трафика AWG-подсети (sniffing tls/http/quic,
followRedirect: true) и правила, ссылающиеся на этот инбаунд, SHALL
рендериться только когда в состоянии настроены параметры AWG-входа; при их
отсутствии конфиг SHALL NOT содержать публичного слушателя tproxy-порта.
Дополнительно SHALL рендериться тестовые SOCKS на каждый путь (127.0.0.1) и
API/stats.

#### Scenario: Оба входа в конфиге

- **WHEN** выполняется рендер при настроенном AWG-входе
- **THEN** в конфиге есть reality-инбаунд и dokodemo-door tproxy-инбаунд с
  followRedirect: true, правила перехвата DNS и блока QUIC по этому инбаунду,
  общие правила роутинга

#### Scenario: Без AWG-входа tproxy-слушателя нет

- **WHEN** выполняется рендер, если в состоянии нет параметров AWG-входа
- **THEN** в конфиге нет инбаунда `awg-tproxy`, нет правил по его тегу и нет
  слушателя tproxy-порта, а reality-вход и остальной роутинг не изменены

### Requirement: Порядок роутинга

Правила SHALL идти в порядке: private → direct; пины → balancer закреплённого
выхода; RU (geosite:category-ru, domain:ru/su/xn--p1ai, geoip:ru, список
outside) → freedom (RU-егресс); заблокированные (списки antifilter/inside,
кастомные blocked) → bal-auto; кастомные direct → direct; далее маршрут по
умолчанию. Порядок SHALL быть именно таким (пины и RU выше списков).

#### Scenario: RU-домен уходит напрямую раньше списков

- **WHEN** запрос идёт на RU-домен, присутствующий и в списке заблокированных
- **THEN** правило RU (direct) срабатывает раньше правила списков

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

### Requirement: Проба наблюдателя

Конфиг SHALL содержать burstObservatory с GET-пробой, дочитывающей тело
(по умолчанию 64 КБ), и параметрами interval/sampling/timeout из состояния.
Проба SHALL применяться ко всем путям, включая awg (freedom+mark).

#### Scenario: Проба покрывает awg-путь

- **WHEN** у выхода есть awg-путь
- **THEN** он включён в subject_selector наблюдателя наравне с reality/xhttp

### Requirement: Блок QUIC с AWG-входа

Конфиг SHALL содержать правило, блокирующее QUIC (udp/443) с AWG-инбаунда
(dokodemo-door), чтобы UDP не уходил через XHTTP-outbound.

#### Scenario: QUIC с AWG-входа блокируется

- **WHEN** с AWG-инбаунда идёт запрос udp/443
- **THEN** правило блокирует его (откат клиента на TCP+TLS)

### Requirement: DNS и RU-егресс

DNS-модуль SHALL резолвить через RU-резолвер; DNS AWG-пиров SHALL
перехватываться. При заданном ru_egress_ip outbound freedom для RU-трафика
SHALL использовать sendThrough = ru_egress_ip.

#### Scenario: RU-егресс со второго IP

- **WHEN** в состоянии задан ru_egress_ip и запрос идёт на RU-сайт
- **THEN** outbound freedom использует sendThrough = ru_egress_ip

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

### Requirement: Учёт очереди приоритета в рендере

При рендере конфига xray SHALL сохраняться упорядоченный приоритет путей
выхода для контроллера перебора; при заданном force выбор в конфиге SHALL
ограничиваться разрешённым протоколом. Тег выхода SHALL позволять однозначно
сопоставить балансировщик выхода и его пути.

#### Scenario: Force отражается в рендере

- **WHEN** у выхода задан force = reality
- **THEN** селектор балансировщика выхода содержит только reality-путь

### Requirement: Access-лог подключений входа

Конфиг входа SHALL поддерживать access-лог: при включённой опции состояния в
конфиге присутствует `log.access` с путём из состояния, чтобы каждое
соединение фиксировалось одной строкой с источником, статусом, назначением,
inbound- и outbound-тегом и email пользователя. Уровень журнала ошибок при
этом SHALL оставаться `warning` (строки доступа от него не зависят).

#### Scenario: Access-лог включён

- **WHEN** в состоянии включён access-лог
- **THEN** в отрендеренном конфиге есть `log.access` с путём из состояния, а
  `log.loglevel` остаётся `warning`

#### Scenario: Access-лог выключен

- **WHEN** в состоянии access-лог выключен
- **THEN** `log.access` отсутствует, `log.loglevel` = `warning`

#### Scenario: Путь лога задаётся состоянием

- **WHEN** путь access-лога изменён в состоянии
- **THEN** рендер использует новый путь, дефолт — каталог конфигурации входа

### Requirement: Ограничение роста access-лога

Система SHALL ограничивать размер файла access-лога: при достижении порога
файл SHALL ротироваться перезапуском логгера xray через его API без
перезапуска процесса xray и разрыва соединений, вытесненные данные SHALL
удаляться.

#### Scenario: Достигнут порог размера

- **WHEN** файл access-лога достиг установленного порога
- **THEN** старый файл удалён, логгер xray пересоздал файл, процесс xray не
  перезапускался

#### Scenario: Ротация не влияет на выбор путей

- **WHEN** ротация выполнена
- **THEN** override'ы балансировщиков и живые соединения сохранены
