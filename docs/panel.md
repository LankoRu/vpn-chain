# Управляющая панель входа (M9) — runbook

Один экран на русском VPS: состояние каналов (выходы, пути, выбор перебора) и
бегущий список подключений — **куда ушёл каждый запрос клиента**. История не
хранится: панель показывает свежее, при рестарте сервиса список собирается заново
из хвоста лога.

```
браузер ──HTTPS──► RU nginx :443 (существующий vhost, auth_basic, секретный путь)
                      │ proxy_pass
                      ▼
              vpn-chain panel serve  127.0.0.1:8787
                      │ читает (только loopback, никаких активных проб)
                      ├─ /etc/vpn-chain/state.json          выходы, очереди, force, пины
                      ├─ /run/vpn-chain/fallback-status.json снимок перебора (пробы, выбор)
                      ├─ xray api bi / statsquery / statsonlineiplist / statssys
                      └─ /var/log/vpn-chain/access.log      направления запросов
```

## Что на экране

- **Каналы выхода** — по каждому выходу: очередь путей, жив/мёртв по пробам,
  стрики `↑n ↓n`, длительность и ошибка последней пробы, намерение контроллера
  и **фактический override xray** (различаются → предупреждение), force, число
  пинов, трафик ↑/↓ по каждому пути. Отдельным блоком — `bal-auto`.
- **Подключения** — последние соединения: время, устройство (source IP),
  транспорт, назначение, **куда** (`выход se · xhttp` / `напрямую (RU)` /
  `заблокирован` / неизвестный тег как есть), пользователь (усечённо), число
  повторов. Kольцо 300 записей, строки `xray api` (`[api -> api]`) отбрасываются.
- **Онлайн** — пользователи и их адреса из `xray api statsonlineiplist -all`;
  если xray не отдаёт карту, блок собирается по последним соединениям.
- Кнопки `reality|xhttp|awg` и `auto` — единственное управляющее действие.
  Применения конфига, рестартов юнитов и ротации ключей в панели **нет**.

## Включение

`state.json`, секция `panel` (по умолчанию включена):

```json
{
  "panel": {
    "enabled": true,
    "port": 8787,
    "access_log": { "enabled": true, "path": "/var/log/vpn-chain/access.log" },
    "ring_size": 300,
    "status_ttl_secs": 2,
    "stale_after_secs": 90,
    "rotate_mib": 8,
    "fallback_status_path": "/run/vpn-chain/fallback-status.json"
  }
}
```

- `access_log.enabled` добавляет `log.access` в рендер (уровень ошибок
  остаётся `warning`), поэтому нужен `render` + apply — **это перезапуск xray и
  разрыв сессий** (окно обслуживания).
- Каталог `/var/log/vpn-chain` создаёт `apply` (права 0700); юнит панели
  дублирует это через `LogsDirectory=`. Без каталога xray не стартует: он
  открывает файл лога при запуске (проверено на v26.11.9).
- Панель: `systemctl enable --now vpn-chain-panel.service` (шаблон
  `config/vpn-chain-panel.service.tpl`).
- Служба перебора должна писать снимок: `vpn-chain fallback run` с
  `--status-file /run/vpn-chain/fallback-status.json` (в шаблоне юнита — по
  умолчанию). Без снимка панель показывает каналы, но помечает статусы как
  устаревшие.

## Доступ

Наружу ничего не открывается: `panel serve` слушает только `127.0.0.1`
(исключение — явный `--allow-non-loopback`, не для сервера).

Быстрый способ — SSH-туннель:

```bash
ssh -L 8787:127.0.0.1:8787 root@<русский VPS>
# затем в браузере http://127.0.0.1:8787/
```

Постоянный доступ — через существующий HTTPS-vhost RU nginx (порт 443 уже
открыт): `config/nginx-panel-location.conf.tpl` — секретный префикс пути,
`auth_basic` (htpasswd `0640 root:www-data`, пароль в `/etc/vpn-chain/panel.pass`
`0600`), `limit_req`, `access_log off`. Все шаги с nginx на сервере — **только
по явной команде**. Реальные пароли и домены в репозиторий не пишутся.

Защищено от случайного/внешнего изменения: записывающий запрос — только `POST`
с носителем страницы (`nonce`, выдаётся при старте процесса), значение force
проверяется по состоянию (нельзя передать чужой тег), при ошибке API состояние
не переписывается.

## Смена force

Кнопка в панели или CLI:

```bash
vpn-chain --state /etc/vpn-chain/state.json exit force se xhttp
vpn-chain --state /etc/vpn-chain/state.json exit force se auto
```

Порядок: `xray api bo -b bal-se se-xhttp` (живой override, без рестарта xray и
без обрыва соединений) → запись `exits[].force` в `state.json`. Контроллер
перебора перечитывает состояние каждый тик и держит выход на закреплённом пути,
даже если он мёртв, — до снятия force. Перерендер конфига при этом не обязателен
(но после него селектор балансировщика тоже сузится).

## Ротация access-лога

Панель владеет access-логом: при размере больше `panel.rotate_mib` МиБ она
дочитывает хвост, переименовывает файл, зовёт `xray api restartlogger
--server=127.0.0.1:10085` и удаляет старый файл. Процесс xray не перезапускается,
override'ы и соединения сохраняются (проверено на pinned v26.11.9). Окно потери —
несколько строк в момент переименования.

## Грабли, проверенные на живом xray v26.11.9

1. `xray api` не имеет команды observatory: статусы проб берутся **только** из
   снимка контроллера. Панель проб не делает (лишние рукопожатия к одному SNI —
   грабля 7, TSPU-заморозка).
2. Флаги `--server`/`-t`/`-json` должны идти **до** позиционных аргументов:
   парсер флагов Go останавливается на первом не-флаге, и вызов
   `api bi -json bal-se --server …` молча уходит на `127.0.0.1:8080`.
3. Дата в access-логе — в формате Go `2026/12/29 14:12:58.187781` (слэши),
   время **локальное** без указания зоны: панель берёт смещение из `date +%z`.
4. Источник бывает в двух видах: `127.0.0.1:52008` (net.Addr у dokodemo) и
   `tcp:127.0.0.1:52005` (Destination у socks) — парсер это учитывает.
5. Разделитель detour зависит от пути выбора: `->`, `>>`, `==>` или тег без
   inbound.
6. Строка `xray api …` сама попадает в access-лог (`[api -> api]`) — эти строки
   фильтруются, иначе опрос панели забил бы список своим шумом.
7. У счётчиков без трафика ключ `value` в JSON отсутствует; пустой ответ
   `statsonlineiplist -all` — `{}`; `api bi` без тега balancer'а отвечает
   «cannot find tag» — теги берутся из состояния.

## Диагностика

```bash
systemctl status vpn-chain-panel.service
journalctl -u vpn-chain-panel.service -f
vpn-chain --state /etc/vpn-chain/state.json panel snapshot | jq '.exits[]|{exit,force,selection,xray_override}'
curl -s http://127.0.0.1:8787/healthz
jq . /run/vpn-chain/fallback-status.json
```

- «xray недоступен» — xray не запущен или адрес API неверен (`--api`).
- «снимок перебора устарел» — `vpn-chain-fallback.service` не работает или
  пишет в другой файл.
- «нераспознанных строк лога: N» — формат строк сменился (обновление xray):
 парсер толерантный, но фикстуру стоит обновить (`tests/fixtures/access.log`).
- Список пуст, при этом `wc -l /var/log/vpn-chain/access.log` растёт — проверь
  `panel.access_log.path` и что конфиг xray содержит этот путь (`jq .log`).

## Приёмка на русском входе (выполнено 2026-12-29)

Проверено живьём, не на моках:

- рендер отличается от ранее применённого конфига ровно одной строкой
  `log.access` (сверка diff-ом перед apply);
- `access.log` создаётся 0600, строки вида
  `from 203.0.113.7:8741 accepted tcp:www.figma.com:443 [reality-in -> awg-fin-awg] email: user-1-reality`
  и пробы `[socks-se-reality -> se-reality]` — фикстура
  `tests/fixtures/access-entrance.log`;
- в списке видно назначение, выход+путь, пользователя (усечённо) и агрегацию
  повторов; служебные `[api -> api]` отсекаются;
- смена force через панель: `api bo` применён, `xray api bi` показывает
  override, `ActiveEnterTimestamp` юнита xray не изменился (сессии целы), после
  возврата в auto контроллер на следующем тике сам восстановил override;
- `panel serve` слушает только `127.0.0.1:8787`, ufw не менялся (22/tcp,
  443/tcp), снаружи путь отдаёт 401 без пароля и 200 с паролем.

Нюансы, найденные при приёмке:

1. На входе есть ручной drop-in `vpn-chain-xray.service.d/30-routing-log.conf`
   с вторым конфигом `/etc/vpn-chain/xray-log.json`. Он **перекрывает** `log`
   из основного конфига: было `loglevel: info` + `access: ""` (access-строки
   лились в journald) + `maskAddress: half` (адреса замазаны — панель бы
   показал `95.27.*.*`). Итог: `{"log":{"access":"/var/log/vpn-chain/access.log","error":"","loglevel":"warning"}}`,
   маскирование снято (файл 0600, root).
2. `limit_req_zone` принимает только `r/s` и `r/m`; `rate=10r/min` — ошибка
   `invalid rate` на `nginx -t`.
3. Онлайн-карта (`xray api statsonlineiplist -all`) пустая, пока в
   `policy.levels.0` нет `statsUserOnline: true` (в v26.11.9 трекинг онлайн
   гейтится именно политикой). Рендер ставит её; без рестарта xray поле не
   применится.
4. `htpasswd` на входе не установлен — используется `openssl passwd -apr1`.
5. Все ссылки в странице и фрагментах **относительные**: под префиксом nginx
   абсолютные `/assets/...` и `/frag/...` уходят в корень vhost и дают 404.
   Редирект для визита без слэша — только с `absolute_redirect off`, иначе
   nginx подставляет порт сокета (8443).

## Откат

```bash
systemctl disable --now vpn-chain-panel.service
# удалить include панели из vhost, nginx -t && systemctl reload nginx
vpn-chain --state /etc/vpn-chain/state.json exit force se auto
```

Полное отключение доступа к данным — выключенный `panel.enabled` плюс снятие
nginx-фрагмента: панель не может слушать наружу сама, а хост-файл состояния
остаётся за root (0600).
