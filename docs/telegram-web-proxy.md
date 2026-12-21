# Telegram WEB-прокси через русский вход (runbook)

Схема: клиент Telegram Desktop (7.1+) → **RU-вход** по нашему домену → RU nginx →
TLS к **выходу** (SE) → telemt на выходе. Нужна, когда выход недоступен из РФ
напрямую (заморозка ТСПУ), а RU-вход доступен.

```
Telegram ──TLS(gost?)──► RU:443 (домен входа, LE-серт)
                            │ xray Reality fallback (не-Reality трафик)
                            ▼
                       RU nginx 127.0.0.1:8443
                            │ TLS к выходу: SNI=<домен выхода>, Host=<домен входа>
                            ▼
                       выход nginx 127.0.0.1:8444 (ssl + proxy_protocol, server_name=<домен входа>)
                            ▼
                       telemt 127.0.0.1:18080 (vhost <домен входа>, профиль user)
```

## Обозначения

- `RU_HOST` — русский VPS (вход), `RU_DOMAIN` — домен входа (A → RU IP), LE-серт на RU.
- `EXIT_HOST` / `EXIT_IP` — зарубежный выход, `EXIT_DOMAIN` — его telemt-домен (есть серт).
- `TG_USER` — имя пользователя telemt на выходе (например `chain-ru`).
- `TG_SECRET` — 32 hex (16 байт), секрет пользователя telemt.

## Шаг 1. Выход: пользователь telemt + профиль + vhost

```toml
# /etc/telemt/telemt.toml
[access.users]
TG_USER = "TG_SECRET"

# новый vhost под домен входа (telemt матчит vhost по Host!)
[[web.vhosts]]
base_path = ""
host = "RU_DOMAIN"
public_addr = "RU_IP:443"

[web.vhosts.decoy]
directory = "/var/www/shvpn"
index = "index.html"
mode = "static_directory"

[[web.vhosts.profiles]]
secret_mode = "dd"
user = "TG_USER"
```

Проверка и рестарт:

```bash
telemt healthcheck /etc/telemt/telemt.toml && systemctl restart telemt
chown telemt:telemt /etc/telemt/telemt.toml && chmod 660 /etc/telemt/telemt.toml
```

## Шаг 2. Выход: nginx-vhost под домен входа

Скопировать существующий telemt-web vhost (127.0.0.1:8444, ssl, proxy_protocol)
и заменить `server_name` на `RU_DOMAIN`, `proxy_pass http://127.0.0.1:18080`.

```bash
cp /etc/nginx/sites-available/shvpn-telemt-web /etc/nginx/sites-available/shvpn-telemt-web-RU
sed -i "s/server_name .*;/server_name RU_DOMAIN;/" /etc/nginx/sites-available/shvpn-telemt-web-RU
ln -sf /etc/nginx/sites-available/shvpn-telemt-web-RU /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

## Шаг 3. RU: vhost на порту Reality-fallback

Порт `127.0.0.1:8443` — это `dest` Reality-инбаунда RU (fallback для не-Reality трафика).

```nginx
server {
    listen 127.0.0.1:8443 ssl http2;      # nginx <1.25: синтаксис "ssl http2" в listen
    server_name RU_DOMAIN;
    ssl_certificate     /etc/vpn-chain/cert/fullchain.pem;   # LE для RU_DOMAIN
    ssl_certificate_key /etc/vpn-chain/cert/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    location ^~ /sub/ { ... }   # подписка: ТОЛЬКО через alias (root даёт 404)

    location / {
        proxy_pass https://EXIT_IP:443;
        proxy_http_version 1.1;
        proxy_ssl_server_name on;
        proxy_ssl_name EXIT_DOMAIN;    # SNI для nginx выхода
        proxy_ssl_verify off;
        proxy_set_header Host $host;   # КРИТИЧНО: telemt матчит vhost по Host
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

## Шаг 4. Подписка (если нужна) — на RU статиком

Файлы `/var/www/sub/<token>.b64` (+`.txt`), в nginx — `location = /sub/<token> { alias ...; }`.

## Шаг 5. Ссылка для клиента

```
tg://webproxy?server=RU_DOMAIN&secret=dd<TG_SECRET>
```

## Проверка

```bash
# на выходе: идёт ли трафик по пользователю
curl -s http://127.0.0.1:9091/web-status | sed -e 's/<[^>]*>/ /g' | grep -aoE 'records [0-9]+|uplink POST [0-9]+|downlink POST [0-9]+'
# ожидаем: uplink POST 204 (приём), downlink POST 200, user=TG_USER
```

Клиент: Telegram Desktop → Settings → Advanced → Connection type → WEB proxy.
iOS/Android WEB поддерживают только HTTPS-carrier (звонки через WEB не работают).

## Грабли (проверено)

1. **telemt матчит vhost по `Host`.** Если RU-nginx подменяет Host на чужой домен —
   telemt отдаёт decoy, клиент «не подключается». Всегда `proxy_set_header Host $host`
   + vhost под RU_DOMAIN в telemt.
2. **Нужен nginx-vhost под RU_DOMAIN и на выходе**, иначе запрос попадёт в
   `default_server` (панель) и до telemt не дойдёт.
3. **`listen ... ssl http2`** (nginx 1.24) — `http2 on;` появился в 1.25.
4. Подписка на RU: только `alias` (с `root` — 404).
5. Диагностика: `[web.debug] enabled = true` в telemt + `PATCH /v1/config?reload=instant`,
   затем **выключить** (пишет метаданные сессий).
6. Если выход заморожен из РФ — используется только путь через RU; прямой профиль
   на выход на клиенте не сработает.