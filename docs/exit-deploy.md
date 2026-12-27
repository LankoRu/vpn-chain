# Runbook: развёртывание зарубежного выхода (xray + nginx + telemt на 443)

Пошаговая схема проверена на живом развёртывании (2026-12-28).
Автоматизация шагов 0–7: `scripts/deploy-exit.sh` (см. --help), включая
регистрацию на RU (`--ru-host`, `--exit-name`): ключ управления с from=-
ограничением, `exit add` + render + ретрай-проба, jq-мердж recover.json.
Runbook остаётся источником смысла шагов, ручной сверки и переключения TG WEB
(раздел «Переключение»). Плейсхолдеры:
`EXIT_DOMAIN` — домен выхода (A → IP выхода), `RU_DOMAIN`/`RU_IP` —
домен и IP русского входа, `SNI` — маска Reality-пути (например
`www.gstatic.com`). Все секреты и адреса — только на серверах и в gitignored
`servers/inventory.md`; в трекерах их быть не должно.

## 0. Подготовка VPS

```bash
# отпечаток ключа сервера сверить через консоль провайдера!
ssh-keyscan -T 5 -t ed25519 EXIT_DOMAIN | ssh-keygen -lf -
# добавить свой публичный ключ (парольный вход только для этого шага)
ssh-copy-id -i ~/.ssh/id_ed25519.pub root@EXIT_DOMAIN
ssh root@EXIT_DOMAIN 'uname -m; grep PRETTY /etc/os-release; ss -lntH; free -m'
```

- Проверить: OS (Ubuntu 24–26), своб. 443/tcp, RAM/диск, страна egress
  (`curl -4 https://ipinfo.io/country`) — не подсеть из реестра РКН.
- Сменить пароль root и отключить парольный вход после добавления ключа.

## 1. Пакеты и firewall

```bash
apt-get update && apt-get install -y nginx libnginx-mod-stream certbot ufw
ufw allow 22/tcp; ufw allow 443/tcp; ufw --force enable
```

## 2. Сертификат Let's Encrypt (HTTP-01, порт 80 только на выпуск)

```bash
systemctl stop nginx
ufw allow 80/tcp
certbot certonly --standalone -n --agree-tos --register-unsafely-without-email -d EXIT_DOMAIN
ufw delete allow 80/tcp
systemctl start nginx
# продление: хуки ufw вокруг renewal (порт 80 открывается только на время проверки)
mkdir -p /etc/letsencrypt/renewal-hooks/{pre,post}
printf '#!/bin/sh\nufw allow 80/tcp >/dev/null\n' > /etc/letsencrypt/renewal-hooks/pre/exit-open80
printf '#!/bin/sh\nufw delete allow 80/tcp >/dev/null\n' > /etc/letsencrypt/renewal-hooks/post/exit-close80
chmod 755 /etc/letsencrypt/renewal-hooks/{pre,post}/exit-*80
```

## 3. Xray (pinned v26.11.9 — версия обязана совпадать с ожиданиями RU)

```bash
d=$(mktemp -d); cd "$d"
curl -fsSLo Xray.zip  https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip
curl -fsSLo Xray.dgst https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip.dgst
[ "$(awk -F'= ' '/^SHA2-256/{print $2}' Xray.dgst)" = "$(sha256sum Xray.zip | cut -d' ' -f1)" ] || exit 1
python3 -m zipfile -e Xray.zip . && install -m 755 xray /usr/local/bin/xray
mkdir -p /usr/local/share/xray
curl -fsSLo /usr/local/share/xray/geoip.dat  https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat
curl -fsSLo /usr/local/share/xray/geosite.dat https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat
```

Ключи и client-параметры (умаск 077, хранить в `/root/vpn-chain-exit.keys`,
`chmod 600`):

```bash
umask 077
xray x25519 > /root/vpn-chain-exit.keys        # Private key → сервер, Public key → в ссылку
uuid=$(cat /proc/sys/kernel/random/uuid); sid=$(openssl rand -hex 4)
```

`/etc/vpn-chain/xray.json` — chain-инбаунд Reality на **loopback**
(`127.0.0.1:10090`), приём PROXY v1, один клиент с `flow=xtls-rprx-vision`,
outbounds: `direct`(freedom)/`block`/`dns`, `dns: 1.1.1.1/8.8.8.8`. Ключевые
поля (полный образец — живой конфиг FR-выхода, не коммитить):

```jsonc
"streamSettings": {
  "network": "tcp", "security": "reality",
  "realitySettings": { "dest": "www.google.com:443", "xver": 0,
    "serverNames": ["SNI"], "privateKey": "<priv>", "shortIds": ["<sid>"] },
  "tcpSettings": { "acceptProxyProtocol": true }   // ОБЯЗАТЕЛЬНО: nginx шлёт PROXY
}
```

Юнит `xray.service` (ExecStart=`/usr/local/bin/xray run -config /etc/vpn-chain/xray.json`,
Restart=on-failure), `xray run -test` до включения, `systemctl enable --now xray`.

## 4. telemt (Telegram WEB, опционально)

Бинарь с проверкой sha256 (релиз `telemt` ≥ 3.5.17, gnu-таргет):

```bash
a=telemt-x86_64-linux-gnu.tar.gz
curl -fsSLO https://github.com/telemt/telemt/releases/download/<tag>/$a{,.sha256}
sha256sum -c $a.sha256 && install -m 755 $(tar -tzf $a | grep -m1 '^.*telemt$') /usr/local/bin/telemt
useradd -r -M -s /usr/sbin/nologin telemt; mkdir -p /etc/telemt /opt/telemt /var/log/telemt /var/www/shvpn
```

`/etc/telemt/telemt.toml` (образец — живой конфиг выхода):

- `[server] port = 8443`, `proxy_protocol = true`, trusted 127.0.0.1 — native
  MTProto слушает **только loopback**;
- отдельный `[[server.listeners]] ip="127.0.0.1" port=18080
  transport="web" proxy_protocol=false reuse_allow=false
  web_client_ip_source="x_forwarded_for"` — WEB-режим;
- `[general.modes] secure=true tls=true` (иначе «No modes enabled»);
- `[[web.vhosts]] host="RU_DOMAIN"` (telemt матчит vhost по **Host**, который
  приходит с RU!) `public_addr="RU_IP:443"` — именно IP, не домен;
- `[web] enabled=true carrier="https"` (iOS понимает только `https`);
- decoy `static_directory /var/www/shvpn`;
- `[access.users]` — таблица `user = "32hex"`, для совместимости с существующими
  клиентскими ссылками завести **того же user и с тем же секретом**, что на
  текущем TG-выходе (`chain-ru`); новый тестовый юзер — отдельный секрет;
- `[[web.vhosts.profiles]] secret_mode="dd"` на каждого юзера.

`chown telemt:telemt /etc/telemt/telemt.toml; chmod 660` (API пишет в конфиг),
`telemt healthcheck` после запуска службы (юнит: User=telemt,
WorkingDirectory=/opt/telemt).

## 5. nginx: stream-SNI-роутер на 443 + vhost'ы

`/etc/nginx/stream.conf` (добавить `include /etc/nginx/stream.conf;` в main
контекст nginx.conf после modules):

```nginx
stream {
    map $ssl_preread_server_name $vpn_backend {
        default          web_cover;
        EXIT_DOMAIN      tg_web;      # TG WEB: SNI домена выхода
        SNI              xray_chain;  # Reality: маска из serverNames
    }
    upstream xray_chain { server 127.0.0.1:10090; }
    upstream tg_web      { server 127.0.0.1:18444; }
    upstream web_cover   { server 127.0.0.1:18443; }
    server {
        listen 443 reuseport;
        listen [::]:443 reuseport;
        ssl_preread on;
        proxy_pass $vpn_backend;
        proxy_protocol on;   # во ВСЕ апстримы — все обязаны принимать
        proxy_timeout 3600s;
    }
}
```

`/etc/nginx/conf.d/exit-https.conf` — два vhost'а на loopback с приёмом PROXY:

```nginx
server {  # сайт-прикрытие (decoy всего прочего SNI)
    listen 127.0.0.1:18443 ssl proxy_protocol default_server;
    http2 on; server_name _;
    ssl_certificate /etc/letsencrypt/live/EXIT_DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/EXIT_DOMAIN/privkey.pem;
    set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;
    root /var/www/html; ...
}
server {  # Telegram WEB
    listen 127.0.0.1:18444 ssl proxy_protocol;
    http2 on; server_name EXIT_DOMAIN;
    ...те же серты...
    set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol;
    location / {
        proxy_pass http://127.0.0.1:18080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;                 # telemt матчит vhost по Host
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off; proxy_read_timeout 3600s; proxy_send_timeout 3600s;
    }
}
```

Удалить дефолтный site nginx; `nginx -t && systemctl reload nginx`.

## 6. Проверка выхода и регистрация на RU

С самого VPS: `ss -lntH` — наружу только 443 (+22); 10090/8443/18443/18444/18080
только loopback.

С **RU VPS** (обязательно именно оттуда, не «порт открыт»):

```bash
# TG WEB: bridge-документ и decoy
curl -s -o /dev/null -w "%{http_code}\n" "https://EXIT_DOMAIN/?bridge=t" -H "Host: RU_DOMAIN"
# ссылка для клиента (тот же секрет, что на текущем TG-выходе):
tg://webproxy?server=RU_DOMAIN&secret=dd<32hex>
```

Подключение как выхода vpn-chain (на RU):

```bash
# ссылка vless://UUID@EXIT_DOMAIN:443?...&security=reality&sni=SNI&pbk=<pub>&fp=chrome&flow=xtls-rprx-vision&sid=<sid>#name
vpn-chain --state /etc/vpn-chain/state.json exit add <имя> --force reality --fwmark <n> --vless '<ссылка>'
vpn-chain --state /etc/vpn-chain/state.json render --config /etc/vpn-chain/xray.json \
  --unit vpn-chain-xray.service --lists /etc/vpn-chain/lists.json
# после рестарта xray дождаться подъёма сокетов (иначе ложный curl=7):
vpn-chain-test <имя> https://api.openai.com/v1/models   # ожидаем 401
```

## 7. Переключение TG WEB с текущего выхода (SE)

RU `sites-available/vpn-chain-cover`: primary — прежний выход, фолбэк — новый
(или смена primary, когда SE выводят):

```nginx
location @tg_secondary {
    proxy_pass https://EXIT_DOMAIN:443;
    proxy_ssl_server_name on; proxy_ssl_name EXIT_DOMAIN; proxy_ssl_verify off;
    proxy_set_header Host $host;                      # критично
    proxy_buffering off; proxy_read_timeout 3600s; proxy_send_timeout 3600s;
}
# в основном location: error_page 502 503 504 = @tg_secondary;
```

`nginx -t && systemctl reload nginx`, затем проверка bridge через RU и
реальная отправка сообщения в Telegram; при сбое — вернуть прежний конфиг из
`.bak`. Секрет на новом бэкенде обязан совпадать, иначе клиенты отвалятся.
Существующие пины без команды не менять.

## Грабли (сверено на FR-деплое)

1. Xray `reality` за nginx **обязан** `tcpSettings.acceptProxyProtocol: true`.
2. telemt: `public_addr` — IP входа (`RU_IP:443`), не домен; vhost `host` —
   **домен входа**; без `[general.modes]` хотя бы одного режима — «No modes
   enabled»; `listen_tcp=false` со `web` тоже валидацию ломает.
3. `curl --connect-to` для проверки TG ломает SNI — проверять URL на домен
   выхода с `-H "Host: RU_DOMAIN"`.
4. Тестировать `vpn-chain-test` сразу после render — xray ещё поднимает
   сокеты, будет ложный `curl=7`.
5. sha256 у Xray лежит в `.dgst` (ключ `SHA2-256=`), отдельного `.sha256` нет.
6. Панели/порты наружу не выставлять: 10090/8443/18443/18444/18080 — loopback;
   проверять сканом с RU.
