# vpn-chain M9: fragment для RU nginx (русский VPS).
#
# Панель слушает только 127.0.0.1:8787 и наружу не открывается. Доступ — через
# существующий HTTPS-vhost входа (127.0.0.1:8443, тот же SNI, что и Reality /
# Telegram WEB), под секретным префиксом с базовой аутентификацией. Никаких
# новых портов и новых SNI на входе (AGENTS: наружу только 22/tcp, 443/tcp,
# 443/udp).
#
# УСТАНОВКА — только по явной команде пользователя. Фрагмент кладётся в
# отдельный include-файл (например /etc/nginx/snippets/vpn-chain-panel.conf),
# ВНЕ маркерных блоков SNI-карты, которыми управляет vpn-chain (грабля 6).
#
# Значения-заполнители (в репозиторий не попадают):
#   PANEL_PREFIX  — случайный суффикс пути, например ctl-9f3a7c
#   RU_DOMAIN     — домен входа (уже в server_name vhost)
#
# 1) В блок http (один раз), например в /etc/nginx/conf.d/vpn-chain-panel.conf:
#
#    limit_req_zone $binary_remote_addr zone=vpn_chain_panel:1m rate=180r/m;
# 180r/m ≈ 3 r/s: страница сама опрашивает панель ~1.5 r/s (список раз в 1 с,
# каналы и онлайн раз в 2 с). Меньше — панель начнёт отвечать 503 на штатной
# работе. Единицы только r/s и r/m (r/min nginx отвергает).
#
# 2) Внутрь существующего server-блока vhost (127.0.0.1:8443):

# визит без слэша: относительный редирект (без absolute_redirect off nginx
# подставит порт сокета — 8443 — и ссылка okaжется битой)
location = /PANEL_PREFIX {
    absolute_redirect off;
    return 301 /PANEL_PREFIX/;
}

location ^~ /PANEL_PREFIX/ {
    # Секретный префикс + базовая аутентификация: перебор путей бесполезен.
    # Внутри страницы все ссылки относительные — панель работает под префиксом.
    limit_req zone=vpn_chain_panel burst=5 nodelay;

    auth_basic           "vpn-chain";
    auth_basic_user_file /etc/vpn-chain/panel.htpasswd;   # 0640 root:www-data

    proxy_pass http://127.0.0.1:8787/;
    proxy_http_version 1.1;
    proxy_set_header Host              $host;
    proxy_set_header X-Forwarded-For   $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    # Учётные данные панели не нужны дальше и не должны светиться в логах.
    proxy_set_header Authorization     "";

    # Список подключений опрашивается раз в 2 с — кэширование не нужно.
    proxy_buffering off;
    access_log off;      # строки доступа панели не пишутся в общий access.log
}

# 3) Пароль (логин admin) — только на сервере, в файл вне репозитория:
#
#    install -m 600 /dev/null /etc/vpn-chain/panel.pass
#    $EDITOR /etc/vpn-chain/panel.pass                 # один секрет, 0600
#    # htpasswd может отсутствовать (apache2-utils не ставится): берём openssl
#    printf 'admin:%s\n' "$(openssl passwd -apr1 $(cat /etc/vpn-chain/panel.pass))" \
#      > /etc/vpn-chain/panel.htpasswd
#    chown root:www-data /etc/vpn-chain/panel.htpasswd
#    chmod 640 /etc/vpn-chain/panel.htpasswd
#
#    # PANEL_PREFIX хранится там же (gitignored servers/ + /etc/vpn-chain/panel.env)
#
# 4) Проверка и применение:
#
#    nginx -t && systemctl reload nginx
#    curl -k -s -o /dev/null -w '%{http_code}\n' https://RU_DOMAIN/PANEL_PREFIX/          # 401
#    curl -k -s -u admin: -o /dev/null -w '%{http_code}\n' https://RU_DOMAIN/PANEL_PREFIX/ # 200
#
# Откат: удалить include из server-блока, nginx -t && systemctl reload nginx,
# при необходимости systemctl stop vpn-chain-panel.service. На поведение
# перебора выходов это не влияет.
