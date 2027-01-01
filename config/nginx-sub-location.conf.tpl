# vpn-chain M5: fragment для RU nginx — персональные подписки.
#
# Подписку отдаёт сервер панели (`vpn-chain panel serve`, слушает только
# 127.0.0.1:8787) на GET /sub/<token>. Наружу роут выставляется этим
# снаппетом: никаких новых портов и SNI на входе (AGENTS: наружу только
# 22/tcp, 443/tcp, 443/udp) — тот же HTTPS-vhost входа (127.0.0.1:8443), что
# используется для панели и Telegram WEB.
#
# В отличие от панели, базовой аутентификации НЕТ: секрет — сам токен в пути
# (32 hex, 16 байт энтропии). Отзывы: `vpn-chain user remove <имя>` (токен
# исчезает из состояния → 404) и `vpn-chain user token-reset <имя>` (старый
# путь умирает сразу).
#
# УСТАНОВКА — только по явной команде пользователя. Фрагмент кладётся в
# отдельный include-файл (например /etc/nginx/snippets/vpn-chain-sub.conf),
# ВНЕ маркерных блоков SNI-карты, которыми управляет vpn-chain (грабля 6).
#
# Значения-заполнители (в репозиторий не попадают):
#   SUB_PREFIX  — случайный префикс пути, например sub-4c1f9d (тогда подписка
#                 лежит на /SUB_PREFIX/<token>)
#   RU_DOMAIN   — домен входа (уже в server_name vhost)
#
# 1) В блок http (один раз), например в /etc/nginx/conf.d/vpn-chain-sub.conf:
#
#    limit_req_zone $binary_remote_addr zone=vpn_chain_sub:1m rate=6r/m;
# # 6r/m на IP: подписку забирают один раз на устройство; перебор токенов
# # должен упираться в лимит, а не в сервер. Единицы только r/s и r/m.
#
# 2) Внутрь существующего server-блока vhost (127.0.0.1:8443):

# Закрытый путь: проксируются ТОЛЬКО токены из 32 hex — наружу не выглядят
# другие роуты панели (/frag/*, /healthz), а `..`-эскейп отсекается
# нормализацией URI и самим шаблоном токена. Без `^~`: regex-локация важнее
# префиксной, поэтому служебные пути падают на 404 ниже.
location /SUB_PREFIX/ {
    return 404;
}

location ~ ^/SUB_PREFIX/(?<sub_token>[0-9a-f]{32})$ {
    # Перебор путей бесполезен: префикс секретен, а токен проверяет vpn-chain.
    limit_req zone=vpn_chain_sub burst=6 nodelay;

    # auth_basic НЕ ставим: клиентские приложения (v2rayNG, Amnezia VPN) не
    # умеют ходить за подпиской с паролем. Доступ ограничен только токеном.
    proxy_pass http://127.0.0.1:8787/sub/$sub_token;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;

    # Ответ — текст с ключом учётки: не светим его в логах и не кэшируем.
    access_log off;
    add_header Cache-Control "no-store" always;
}

# 3) Проверка и применение (наружу смотрим на 443 — SNI-роутер ведёт на
#    vhost 127.0.0.1:8443; сам 8443 наружу не слушается):
#
#    nginx -t && systemctl reload nginx
#    curl -s -o /dev/null -w '%{http_code}\n' https://RU_DOMAIN/SUB_PREFIX/deadbeefdeadbeefdeadbeefdeadbeef   # 404
#    curl -s https://RU_DOMAIN/SUB_PREFIX/TOKEN | head -2                                          # vless://...
#
# 4) Пользователю выдаётся ссылка вида
#    https://RU_DOMAIN:8443/SUB_PREFIX/<token> — её печатает
#    `vpn-chain user sub <имя>` (SUB_PREFIX подставляется literal-ом; реальный
#    префикс передаётся флагом --url-base).
#
# Откат: удалить include из server-блока, nginx -t && systemctl reload nginx.
# На Reality/AWG-трафик это не влияет: подписка — только раздача параметров
# входа, роут `panel serve` остаётся на loopback.
