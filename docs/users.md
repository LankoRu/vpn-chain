# Пользователи RU-входа и персональные подписки (M5)

Одна учётка = одно устройство на каждый вход. У человека два телефона — два
пользователя (`user add`). Reality-клиент и AWG-пир у каждого свои;
переименование и отключение identity не меняют.

Накопительного учёта трафика в проекте **нет** (решение 2026-12-29): «кто
сейчас на входе» смотрят во вкладках панели «Подключения» и «Онлайн»
(`docs/panel.md`), история расхода не хранится.

## Модель

`state.json` → `users[]`:

| поле | смысл |
|---|---|
| `id` | стабильный номер; из него `email = user-<id>-reality` в конфиге xray |
| `name` | display-имя, уникально, меняется без последствий |
| `reality_uuid` | identity Reality-входа |
| `awg_public_key` / `awg_address` | identity AWG-входа (пир + адрес из `entrance.awg.subnet`) |
| `enabled` | `false` — пользователя нет в клиентах Reality и в пирах AWG, ключи целы |
| `sub_token` | 32 hex, путь `/sub/<token>`; отсутствует, пока подписку не выпускали |

Инварианты (валидация состояния): уникальный id/имя/UUID/ключ/адрес/токен,
`id > 0`, адрес пира — в подсети входа, пользователи возможны только при
настроенном `entrance.awg`. Приватного ключа клиента в состоянии нет ни при
каких условиях.

## CLI или панель

Вкладка «Пользователи» панели (`docs/panel.md`) покрывает типовые операции:
добавить, переименовать, отключить/включить, удалить, выпустить токен и показать
параметры подключения; применение к живому входу — отдельной кнопкой. Приватный
ключ клиента AmneziaWG не отдаёт ни то, ни другое — готовый конфиг с ключом на
сервере выпускает только CLI (`awg client`), и это ротация identity.

## Команды

Все — под общим флагом `--state /etc/vpn-chain/state.json`.

```bash
vpn-chain user add <имя> [--public-key <ключ>] [--reality-uuid <uuid>]
                         [--address 10.9.0.7] [--awg-out /path/bob.conf]
                         [--config /etc/vpn-chain/xray.json --unit xray [--lists …] [--no-awg]]
vpn-chain user list
vpn-chain user show <имя|id>
vpn-chain user rename <имя|id> "<новое имя>"
vpn-chain user disable <имя|id> [--config …]     # временная блокировка
vpn-chain user enable  <имя|id> [--config …]
vpn-chain user remove  <имя|id> [--config …]     # отзыв учётки
vpn-chain user sub      <имя|id> [--print] [--url-base https://домен/ПРЕФИКС]
vpn-chain user token-reset <имя|id> [--url-base …]
```

**Без `--config` меняется только состояние** — xray не перезапускается, AWG не
переприменяется (защита от случайного обрыва сессий). С `--config` команда
делает полный цикл: рендер → `xray run -test` → атомарная замена →
`systemctl restart <unit>` → `awg apply` (setconf пиеров входа, если
`entrance.awg` задан и не указан `--no-awg`).

Порядок на живом входе (только по явной команде):

```bash
vpn-chain --state /etc/vpn-chain/state.json user add bob \
  --awg-out /root/bob.conf \
  --config /etc/vpn-chain/xray.json --unit xray
# bob получает: vless-ссылку (user sub --print) и /root/bob.conf
```

Выданное устройство: `user disable` — временно убрать (ключи вернутся при
`enable`); `user remove` — уволить совсем; `awg client <имя>` — перевыпустить
AWG-пару, если есть подозрение на компрометацию (это **ротация** identity: прежний конфиг
перестаёт работать, нужен `awg apply`).

## Подписка

Текст подписки отдаёт **сервер панели** (`vpn-chain panel serve`, loopback) на
`GET /sub/<token>`: `text/plain` со ссылкой Reality (`flow=
xtls-rprx-vision`, `pbk`, `sni`, `sid`, `fp`) и параметрами AWG-входа для
режима «ключи генерирует клиент». Приватных ключей в выдаче нет; готовый
конфиг AmneziaWG с ключами на сервере — `vpn-chain awg client <имя>`.

Наружу роут выставляется снаппетом nginx
[`../config/nginx-sub-location.conf.tpl`](../config/nginx-sub-location.conf.tpl):
`location ~ ^/SUB_PREFIX/(?<sub_token>[0-9a-f]{32})$ → proxy_pass
http://127.0.0.1:8787/sub/$sub_token`, без `auth_basic` (секрет — сам токен),
с `limit_req` и `access_log off`. Прочие пути панели наружу не выглядят:
префиксная `location /SUB_PREFIX/ { return 404; }`.

Публичный URL: `https://<домен входа>/SUB_PREFIX/<token>` (наружный 443:
SNI-роутер nginx ведёт с него на loopback-vhost 127.0.0.1:8443). `user sub`
печатает его с литералом `SUB_PREFIX` — реальный префикс передаётся
`--url-base`.

Отзыв:

* `user remove` — токена нет в состоянии → 404 немедленно;
* `user token-reset` — старый путь умирает сразу, новый токен в выводе;
* `user disable` — 403 (учётка отключена), ключи сохраняются.

Состояние читается на каждый запрос подписки, поэтому отзыв не зависит от
кэша и не требует перезапуска панели.

## Формат ключей (проверено на живом xray v26.11.9)

Xray оперирует ключами Reality в **base64url без выравнивания**: `xray x25519`
печатает 43 символа, где `+`/`/` заменены на `-`/`_`, и клиент собирает
REALITY-конфиг только из такого начертания — с `pbk=…=` или со стандартным
алфавитом выходит `Failed to build REALITY config: invalid "password"`.
`reality_link` выводит pbk через `awg::reality_public_key` (url-safe, без `=`);
приватный ключ входа читается в обоих алфавитах и с `=` и без — на RU-входе
ключ был каноничным, а следующая генерация могла дать `-`/`_`. В конфиге AmneziaWG
ключи остаются каноничными 44 символами — там другое соглашение.

Проверка ссылки без телефона (на самом входе, клиент — тот же бинарь xray):
взять uuid и `pbk` из `user show <имя>`, собрать конфиг с
`streamSettings.realitySettings{fingerprint, serverName=<домен входа>,
password=<pbk>, shortId=""}` (в v26.11.9 поле называется `password`), поднять
socks-инбаунд на loopback и прогнать `curl -x socks5h://127.0.0.1:<порт>`
RU-сайт (ожидаем 200 напрямую) и `https://www.youtube.com/generate_204`
(ожидаем 204 через выход).

## Граничные случаи

* **`entrance.awg` не настроен** — `user add` отказывает (пользователь без
  пира делает состояние невалидным). Настройка входа: `docs/awg.md`.
* **Подсеть входа заполнена** — `не осталось свободных адресов`: расширить
  `entrance.awg.subnet` (и `ufw allow from …`, и nft-правила tproxy).
* **`disable` не рвёт живые соединения** мгновенно: новые клиенты применяются
  при рестарте xray, старые сессии доживают до таймаута.
* **Панель не запущена** — подписка недоступна (роут живёт в `panel serve`);
  управление юзерами из CLI при этом работает.
* **Утечка URL подписки** = компрометация учётки: `user token-reset` +
  `awg client` (ротация AWG-ключа).

## Тесты

`cargo test --test users` (CLI поверх temp-state с mock-раннером),
`src/users.rs` (юнит: генерация identity, подсеть, токены, ссылки),
`cargo test --test xray_render` (матрица с несколькими юзерами и
`xray run -test` при `VPN_CHAIN_XRAY_BIN`), роут подписки — тесты
`src/panel/server.rs`.
