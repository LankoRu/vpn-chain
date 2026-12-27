#!/usr/bin/env bash
# deploy-exit.sh — развёртывание зарубежного выхода vpn-chain на чистом VPS:
# nginx stream-SNI на 443 + Xray (pinned) chain-reality + telemt (Telegram WEB).
# Запускать с управляющей машины; на VPS должен быть настроен вход по ключу
# (ssh-copy-id). Порядок шагов и смысл проверок — docs/exit-deploy.md.
#
# Использование:
#   scripts/deploy-exit.sh EXIT_DOMAIN --ru-domain RU_DOMAIN --ru-ip RU_IP \
#       [--tg-user chain-ru --tg-secret 32hex] [--sni MASK] [--no-telemt] \
#       [--ssh-user root] [--ru-host root@RU] [--exit-name se]
# Идемпотентен: готовые конфиги не затирает, повторный запуск = донастройка.
# Секреты генерируются/хранятся только на сервере (0600); stdout — публичные
# значения. В репозиторий адреса/секреты не попадают.
set -euo pipefail

XRAY_VERSION="${XRAY_VERSION:-v26.11.9}"
TELEMT_VERSION="${TELEMT_VERSION:-3.5.17}"
SSH_USER=root
EXIT_DOMAIN=""
RU_DOMAIN=""
RU_IP=""
SNI=www.gstatic.com
TG_USER=""
TG_SECRET=""
WITH_TELEMT=1
RU_HOST=""
EXIT_NAME=""
# Внутренние порты (наружу не публикуются).
XRAY_PORT=10090
WEB_PORT=18080
MT_PORT=8443
COVER_PORT=18443
TGWEB_PORT=18444
API_PORT=9091

log() { printf '>>> %s\n' "$*"; }
die() { printf 'ОШИБКА: %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,14p' "$0" | cut -c3-; }

while [ $# -gt 0 ]; do
    case "$1" in
        --ssh-user) SSH_USER=${2:?}; shift 2 ;;
        --sni) SNI=${2:?}; shift 2 ;;
        --ru-domain) RU_DOMAIN=${2:?}; shift 2 ;;
        --ru-ip) RU_IP=${2:?}; shift 2 ;;
        --tg-user) TG_USER=${2:?}; shift 2 ;;
        --tg-secret) TG_SECRET=${2:?}; shift 2 ;;
        --no-telemt) WITH_TELEMT=0; shift ;;
        --ru-host) RU_HOST=${2:?}; shift 2 ;;
        --exit-name) EXIT_NAME=${2:?}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --*) die "неизвестный флаг $1" ;;
        *) [ -z "$EXIT_DOMAIN" ] && EXIT_DOMAIN=$1 || die "лишний аргумент: $1"; shift ;;
    esac
done

[ -n "$EXIT_DOMAIN" ] || { usage; die "нужен EXIT_DOMAIN"; }
# Формат аргументов — строгий whitelist: значения подставляются в команды
# на сервере, произвольные строки недопустимы.
is_domain() { grep -Eq '^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$' <<< "$1"; }
is_ipv4() { grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' <<< "$1"; }
is_user() { grep -Eq '^[a-z][a-z0-9_-]{0,30}$' <<< "$1"; }
is_domain "$EXIT_DOMAIN" || die "плохой домен выхода: $EXIT_DOMAIN"
is_domain "$SNI" || die "плохая SNI-маска"
if [ -n "$RU_HOST" ]; then
    RU_HOST=${RU_HOST#ssh://}
    ruh=${RU_HOST#*@}
    is_domain "$ruh" || is_ipv4 "$ruh" || die "плохой --ru-host: $RU_HOST"
    is_user "${RU_HOST%%@$ruh}" || die "плохой пользователь в --ru-host"
fi
[ -n "$EXIT_NAME" ] || EXIT_NAME=${EXIT_DOMAIN%%.*}
grep -Eq '^[a-z][a-z0-9_-]{0,30}$' <<< "$EXIT_NAME" || die "--exit-name: только [a-z0-9_-], начинаясь с буквы (получено $EXIT_NAME)"
if [ "$WITH_TELEMT" = 1 ]; then
    is_domain "$RU_DOMAIN" && is_ipv4 "$RU_IP" || die "для telemt нужны --ru-domain и --ru-ip (или --no-telemt)"
    if [ -n "$TG_USER" ]; then
        is_user "$TG_USER" || die "плохое имя tg-юзера"
        grep -Eq '^[0-9a-f]{32}$' <<< "$TG_SECRET" || die "--tg-secret: 32 hex"
    fi
fi

SSH=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 "$SSH_USER@$EXIT_DOMAIN")
"${SSH[@]}" 'true' || die "ssh как $SSH_USER@$EXIT_DOMAIN не проходит — настрой ключ (ssh-copy-id)"
remote_ip=$(dig +short "$EXIT_DOMAIN" 2>/dev/null | grep -E '^[0-9.]+$' | head -1 || true)

# ---------------------------------------------------------------- stage 0
log "0. Проверки VPS"
"${SSH[@]}" env DNS_IP="$remote_ip" 'bash -s' <<'STAGE0'
set -e
arch=$(uname -m)
[ "$arch" = x86_64 ] || echo "ВНИМАНИЕ: не x86_64 ($arch) — имена артефактов могут отличаться"
echo "ОС: $(grep -m1 PRETTY_NAME /etc/os-release | cut -d'"' -f2)"
egress=$(curl -4fsS --max-time 8 https://api.ipify.org || echo '??')
echo "страна egress: $(curl -4fsS --max-time 8 https://ipinfo.io/country || echo '??') (ip $egress)"
[ -z "$DNS_IP" ] || [ "$DNS_IP" = "$egress" ] || echo "ВНИМАНИЕ: A-запись ($DNS_IP) != egress IP ($egress)"
busy=$(ss -lntH | awk '{print $4}' | grep -oE ':[0-9]+$' | sort -u | tr '\n' ' ')
echo "слушают: $busy"
STAGE0

# ---------------------------------------------------------------- stage 1
log "1. Пакеты и firewall"
"${SSH[@]}" 'bash -s' <<'STAGE1'
set -e
export DEBIAN_FRONTEND=noninteractive
if ! command -v ufw >/dev/null || ! command -v nginx >/dev/null || ! command -v certbot >/dev/null; then
    apt-get update -qq
    apt-get install -y -qq nginx libnginx-mod-stream certbot ufw python3 >/dev/null
fi
if ufw status | grep -q "Status: inactive"; then
    ufw allow 22/tcp >/dev/null
    ufw allow 443/tcp >/dev/null
    ufw --force enable >/dev/null
else
    ufw status | grep -q '^443/tcp' || ufw allow 443/tcp >/dev/null
fi
echo "nginx: $(nginx -v 2>&1)"; ufw status | sed -n '1,8p'
STAGE1

# ---------------------------------------------------------------- stage 2
log "2. Сертификат Let's Encrypt (порт 80 только на выпуск)"
"${SSH[@]}" env DOMAIN="$EXIT_DOMAIN" 'bash -s' <<'STAGE2'
set -e
if ! certbot certificates 2>/dev/null | grep -q "Domain: $DOMAIN"; then
    systemctl stop nginx
    ufw allow 80/tcp >/dev/null
    certbot certonly --standalone -n --agree-tos --register-unsafely-without-email -d "$DOMAIN"
    ufw delete allow 80/tcp >/dev/null || true
    systemctl start nginx
else
    echo "сертификат уже выпущен"
fi
mkdir -p /etc/letsencrypt/renewal-hooks/pre /etc/letsencrypt/renewal-hooks/post
[ -x /etc/letsencrypt/renewal-hooks/pre/vpn-chain-open80 ] || {
    printf '#!/bin/sh\nufw allow 80/tcp >/dev/null\n' > /etc/letsencrypt/renewal-hooks/pre/vpn-chain-open80
    chmod 755 /etc/letsencrypt/renewal-hooks/pre/vpn-chain-open80
}
[ -x /etc/letsencrypt/renewal-hooks/post/vpn-chain-close80 ] || {
    printf '#!/bin/sh\nufw delete allow 80/tcp >/dev/null\n' > /etc/letsencrypt/renewal-hooks/post/vpn-chain-close80
    chmod 755 /etc/letsencrypt/renewal-hooks/post/vpn-chain-close80
}
STAGE2

# ---------------------------------------------------------------- stage 3
log "3. Xray $XRAY_VERSION + ключи + конфиг + юнит"
"${SSH[@]}" env DOMAIN="$EXIT_DOMAIN" VER="$XRAY_VERSION" SNI="$SNI" XRAY_PORT="$XRAY_PORT" 'bash -s' <<'STAGE3'
set -e
log() { printf '>>> %s\n' "$*"; }
have=$(/usr/local/bin/xray version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
want=${VER#v}
if [ "$have" != "$want" ]; then
    d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
    cd "$d"
    curl -fsSLo Xray.zip "https://github.com/XTLS/Xray-core/releases/download/$VER/Xray-linux-64.zip"
    curl -fsSLo Xray.dgst "https://github.com/XTLS/Xray-core/releases/download/$VER/Xray-linux-64.zip.dgst"
    want_sha=$(awk -F'= ' '/^SHA2-256/{print $2}' Xray.dgst)
    got_sha=$(sha256sum Xray.zip | cut -d' ' -f1)
    [ "$want_sha" = "$got_sha" ] || { echo "sha256 Xray не совпал"; exit 1; }
    python3 -m zipfile -e Xray.zip .
    install -m 755 xray /usr/local/bin/xray
fi
mkdir -p /usr/local/share/xray /etc/vpn-chain
for f in geoip.dat geosite.dat; do
    [ -s "/usr/local/share/xray/$f" ] || curl -fsSLo "/usr/local/share/xray/$f" \
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/$f"
done
umask 077
if [ ! -s /root/vpn-chain-exit.keys ]; then
    kp=$(/usr/local/bin/xray x25519)
    priv=$(printf '%s\n' "$kp" | awk '/^PrivateKey:/{print $2}')
    pub=$(printf '%s\n' "$kp" | awk '/PublicKey/{print $NF}')
    uuid=$(cat /proc/sys/kernel/random/uuid)
    sid=$(openssl rand -hex 4)
    printf 'PRIVATE_KEY=%s\nPUBLIC_KEY=%s\nUUID=%s\nSID=%s\nSNI=%s\n' "$priv" "$pub" "$uuid" "$sid" "$SNI" \
        > /root/vpn-chain-exit.keys
fi
if [ ! -s /etc/vpn-chain/xray.json ]; then
    . /root/vpn-chain-exit.keys
    cat > /etc/vpn-chain/xray.json <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "tag": "chain-reality",
    "listen": "127.0.0.1",
    "port": $XRAY_PORT,
    "protocol": "vless",
    "settings": {"clients": [{"id": "$UUID", "flow": "xtls-rprx-vision"}], "decryption": "none"},
    "streamSettings": {
      "network": "tcp",
      "security": "reality",
      "realitySettings": {"show": false, "dest": "www.google.com:443", "xver": 0,
        "serverNames": ["$SNI"], "privateKey": "$PRIVATE_KEY", "shortIds": ["$SID"]},
      "tcpSettings": {"acceptProxyProtocol": true}
    },
    "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]}
  }],
  "outbounds": [
    {"tag": "direct", "protocol": "freedom", "settings": {"domainStrategy": "UseIP"}},
    {"tag": "block", "protocol": "blackhole"},
    {"tag": "dns-out", "protocol": "dns"}
  ],
  "routing": {"rules": [{"type": "field", "network": "udp", "port": "53", "outboundTag": "dns-out"}]},
  "dns": {"servers": ["1.1.1.1", "8.8.8.8"]}
}
JSON
fi
/usr/local/bin/xray run -test -config /etc/vpn-chain/xray.json >/dev/null
if [ ! -f /etc/systemd/system/xray.service ]; then
    cat > /etc/systemd/system/xray.service <<'UNIT'
[Unit]
Description=Xray (vpn-chain exit)
After=network-online.target
Wants=network-online.target

[Service]
User=root
WorkingDirectory=/root
ExecStart=/usr/local/bin/xray run -config /etc/vpn-chain/xray.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
UNIT
fi
systemctl daemon-reload
systemctl enable --now xray >/dev/null
systemctl restart xray
systemctl is-active xray
. /root/vpn-chain-exit.keys
printf 'vless://%s@%s:443?type=tcp&security=reality&sni=%s&pbk=%s&fp=chrome&flow=xtls-rprx-vision&sid=%s#vpn-chain-exit\n' \
    "$UUID" "$DOMAIN" "$SNI" "$PUBLIC_KEY" "$SID" > /root/vpn-chain-exit.link
log "ссылка выхода (для exit add на RU): /root/vpn-chain-exit.link"
log "sni=$SNI sid=$SID (публичные параметры; pbk в ссылке)"
STAGE3

# ---------------------------------------------------------------- stage 4
if [ "$WITH_TELEMT" = 1 ]; then
    log "4. telemt $TELEMT_VERSION"
    "${SSH[@]}" env VER="$TELEMT_VERSION" RU_DOMAIN="$RU_DOMAIN" RU_IP="$RU_IP" SNI="$SNI" \
        MT_PORT="$MT_PORT" WEB_PORT="$WEB_PORT" API_PORT="$API_PORT" TG_USER="$TG_USER" TG_SECRET="$TG_SECRET" 'bash -s' <<'STAGE4'
set -e
log() { printf '>>> %s\n' "$*"; }
SHARED_USER=${TG_USER:-}; SHARED_SECRET=${TG_SECRET:-}
have=$(/usr/local/bin/telemt --version 2>/dev/null | grep -oE '[0-9.]+' | head -1 || true)
if [ "$have" != "$VER" ]; then
    d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
    cd "$d"
    a=telemt-x86_64-linux-gnu.tar.gz
    curl -fsSLo "$a" "https://github.com/telemt/telemt/releases/download/$VER/$a"
    curl -fsSLo "$a.sha256" "https://github.com/telemt/telemt/releases/download/$VER/$a.sha256"
    sha256sum -c "$a.sha256"
    tar -xzf "$a"
    p=$(find . -type f -name telemt -print -quit)
    install -m 755 "$p" /usr/local/bin/telemt
fi
id -u telemt >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin telemt
mkdir -p /etc/telemt /opt/telemt /var/log/telemt /var/www/shvpn
[ -s /var/www/shvpn/index.html ] || printf '<!doctype html><html><body><h1>Storage</h1></body></html>' > /var/www/shvpn/index.html
umask 077
LOCAL_KEYS=/root/vpn-chain-telemt.keys
[ -s "$LOCAL_KEYS" ] || printf 'TG_USER=%s\nTG_SECRET=%s\n' chain-$(date +%s | tail -c5) "$(openssl rand -hex 16)" > "$LOCAL_KEYS"
LU=$(grep -m1 '^TG_USER=' "$LOCAL_KEYS" | cut -d= -f2)
LS=$(grep -m1 '^TG_SECRET=' "$LOCAL_KEYS" | cut -d= -f2)
if [ ! -s /etc/telemt/telemt.toml ]; then
    {
        printf '%s\n' \
            '[general]' 'use_middle_proxy = true' 'log_level = "normal"' '' \
            '[general.modes]' 'secure = true' 'tls = true' '' \
            '[server]' "port = $MT_PORT" 'proxy_protocol = true' \
            'proxy_protocol_trusted_cidrs = ["127.0.0.1/32", "::1/128"]' '' \
            '[server.api]' 'enabled = true' "listen = \"127.0.0.1:$API_PORT\"" \
            'whitelist = ["127.0.0.1/32", "::1/128"]' '' \
            '[[server.listeners]]' 'ip = "127.0.0.1"' '' \
            '[[server.listeners]]' 'ip = "127.0.0.1"' "port = $WEB_PORT" \
            'transport = "web"' 'proxy_protocol = false' 'reuse_allow = false' \
            'web_client_ip_source = "x_forwarded_for"' \
            'web_trusted_proxy_cidrs = ["127.0.0.1/32"]' '' \
            '[censorship]' "tls_domain = \"$SNI\"" 'mask = false' 'tls_emulation = false' '' \
            '[web]' 'enabled = true' 'carrier = "https"' '' \
            '[[web.vhosts]]' "host = \"$RU_DOMAIN\"" 'base_path = ""' \
            "public_addr = \"$RU_IP:443\"" '' \
            '[web.vhosts.decoy]' 'mode = "static_directory"' \
            'directory = "/var/www/shvpn"' 'index = "index.html"' '' \
            '[[web.vhosts.profiles]]' "user = \"$LU\"" 'secret_mode = "dd"'
        if [ -n "$SHARED_USER" ]; then
            printf '\n%s\n' '[[web.vhosts.profiles]]' "user = \"$SHARED_USER\"" 'secret_mode = "dd"'
        fi
        printf '\n%s\n' '[access.users]' "$LU = \"$LS\""
        [ -n "$SHARED_USER" ] && printf '%s = "%s"\n' "$SHARED_USER" "$SHARED_SECRET"
        true
    } > /etc/telemt/telemt.toml
fi
chown telemt:telemt /etc/telemt/telemt.toml /opt/telemt /var/log/telemt
chmod 660 /etc/telemt/telemt.toml
if [ ! -f /etc/systemd/system/telemt.service ]; then
    cat > /etc/systemd/system/telemt.service <<'UNIT'
[Unit]
Description=telemt (vpn-chain exit)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=telemt
Group=telemt
WorkingDirectory=/opt/telemt
ExecStart=/usr/local/bin/telemt /etc/telemt/telemt.toml
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
UNIT
fi
systemctl daemon-reload
systemctl enable --now telemt >/dev/null 2>&1 || true
systemctl restart telemt
sleep 2
systemctl is-active telemt
log "tg-профиль: локальный юзер $(grep -m1 TG_USER= /root/vpn-chain-telemt.keys | cut -d= -f2); для общего с другими выходами юзера добавь вручную ([access.users] + profile)"
log "ссылка: tg://webproxy?server=$RU_DOMAIN&secret=dd<секрет юзера>"
STAGE4
fi

# ---------------------------------------------------------------- stage 5
log "5. nginx: stream-SNI + vhost-прикрытие + TG WEB"
"${SSH[@]}" env DOMAIN="$EXIT_DOMAIN" SNI="$SNI" WITH_TELEMT="$WITH_TELEMT" \
    XRAY_PORT="$XRAY_PORT" WEB_PORT="$WEB_PORT" COVER_PORT="$COVER_PORT" TGWEB_PORT="$TGWEB_PORT" 'bash -s' <<'STAGE5'
set -e
mkdir -p /var/www/html
[ -s /var/www/html/index.html ] || printf '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Docs</title></head><body><h1>Document storage</h1></body></html>\n' > /var/www/html/index.html
rm -f /etc/nginx/sites-enabled/default
{
    printf '%s\n' 'stream {' '    map $ssl_preread_server_name $vpn_backend {' \
        '        default                 web_cover;'
    [ "$WITH_TELEMT" = 1 ] && printf '        %-23s tg_web;\n' "$DOMAIN"
    printf '        %-23s xray_chain;\n' "$SNI"
    printf '%s\n' '    }' \
        "    upstream xray_chain { server 127.0.0.1:$XRAY_PORT; }" \
        "    upstream tg_web      { server 127.0.0.1:$TGWEB_PORT; }" \
        "    upstream web_cover   { server 127.0.0.1:$COVER_PORT; }" \
        '    server {' \
        '        listen 443 reuseport;' \
        '        listen [::]:443 reuseport;' \
        '        ssl_preread on;' \
        '        proxy_pass $vpn_backend;' \
        '        proxy_protocol on;' \
        '        proxy_timeout 3600s;' \
        '    }' '}'
} > /etc/nginx/stream.conf
grep -q 'stream.conf' /etc/nginx/nginx.conf ||
    sed -i '/include \/etc\/nginx\/modules-enabled\/\*\.conf;/a include /etc/nginx/stream.conf;' /etc/nginx/nginx.conf
cat > /etc/nginx/conf.d/vpn-chain-exit.conf <<NGX
server {
    listen 127.0.0.1:$COVER_PORT ssl proxy_protocol default_server;
    http2 on;
    server_name _;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    root /var/www/html;
    index index.html;
    location / { try_files \$uri \$uri/ /index.html; }
}
server {
    listen 127.0.0.1:$TGWEB_PORT ssl proxy_protocol;
    http2 on;
    server_name $DOMAIN;
    ssl_certificate /etc/letsencrypt/live/$DOMAIN/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/$DOMAIN/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    set_real_ip_from 127.0.0.1;
    real_ip_header proxy_protocol;
    location / {
        proxy_pass http://127.0.0.1:$WEB_PORT;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
NGX
nginx -t
systemctl enable nginx >/dev/null 2>&1
systemctl reload nginx 2>/dev/null || systemctl restart nginx
STAGE5

# ---------------------------------------------------------------- stage 6
log "6. Проверки"
"${SSH[@]}" env DOMAIN="$EXIT_DOMAIN" API_PORT="$API_PORT" COVER_PORT="$COVER_PORT" \
    MT_PORT="$MT_PORT" TGWEB_PORT="$TGWEB_PORT" WEB_PORT="$WEB_PORT" XRAY_PORT="$XRAY_PORT" 'bash -s' <<'STAGE6'
set -e
leak=$(ss -lntH | awk '{print $4}' | grep -E "(0\.0\.0\.0|\[::\]):($XRAY_PORT|$MT_PORT|$WEB_PORT|$COVER_PORT|$TGWEB_PORT|$API_PORT)$" || true)
[ -z "$leak" ] || { echo "ВНИМАНИЕ: служебные порты торчат наружу: $leak"; exit 1; }
echo "ok: служебные порты только loopback"
for svc in xray telemt nginx; do
    systemctl is-active "$svc" >/dev/null 2>&1 && echo "$svc: active" || echo "$svc: НЕ активна"
done
code=$(curl -sk --resolve "$DOMAIN:443:127.0.0.1" "https://$DOMAIN/" --max-time 8 -o /dev/null -w '%{http_code}' || echo 000)
echo "прикрытие через 443 (self-loopback): HTTP $code"
[ -f /root/vpn-chain-exit.link ] && echo "готово: ссылка выхода в /root/vpn-chain-exit.link"
STAGE6

# ---------------------------------------------------------------- stage 7
if [ -n "$RU_HOST" ]; then
    log "7. Регистрация выхода на RU ($RU_HOST)"
    RS=(ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=8 "$RU_HOST")
    "${RS[@]}" 'true' || die "нет ssh на $RU_HOST — регистрация невозможна (сам выход готов)"
    RU_EGRESS=$("${RS[@]}" 'curl -4fsS --max-time 8 https://api.ipify.org || curl -4fsS --max-time 8 https://checkip.amazonaws.com' | tr -cd '0-9.')
    [ -n "$RU_EGRESS" ] || die "не удалось узнать egress IP RU"
    CONTROL_PUB=$("${RS[@]}" env DOMAIN="$EXIT_DOMAIN" SUSER="$SSH_USER" 'bash -s' <<'STAGE7C'
set -e
umask 077
mkdir -p /root/.ssh; touch /root/.ssh/config; chmod 600 /root/.ssh/config
[ -f /root/.ssh/vpn_chain_control ] || ssh-keygen -t ed25519 -N "" -C vpn-chain-control -f /root/.ssh/vpn_chain_control >/dev/null
if ! grep -q "vpn_chain_control" /root/.ssh/config; then
    {
        echo ""
        echo "Host $DOMAIN"
        echo "    User $SUSER"
        echo "    IdentityFile /root/.ssh/vpn_chain_control"
        echo "    IdentitiesOnly yes"
    } >> /root/.ssh/config
fi
cat /root/.ssh/vpn_chain_control.pub
STAGE7C
)
    [ -n "$CONTROL_PUB" ] || die "пустой публичный ключ управления"
    "${SSH[@]}" env CONTROL_PUB="$CONTROL_PUB" FROM_IP="$RU_EGRESS" 'bash -s' <<'STAGE7K'
set -e
mkdir -p /root/.ssh; chmod 700 /root/.ssh; touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
grep -qF "vpn-chain-control" /root/.ssh/authorized_keys || printf 'from="%s" %s\n' "$FROM_IP" "$CONTROL_PUB" >> /root/.ssh/authorized_keys
echo "ключ управления добавлен (from=$FROM_IP)"
STAGE7K
    LINK=$("${SSH[@]}" 'cat /root/vpn-chain-exit.link')
    [ -n "$LINK" ] || die "на выходе нет /root/vpn-chain-exit.link"
    # ссылка уходит на RU по stdin (не через argv/env локального процесса)
    printf '%s\n' "$LINK" | "${RS[@]}" 'umask 077; cat > /run/vpn-chain-register-link'
    "${RS[@]}" env NAME="$EXIT_NAME" DOMAIN="$EXIT_DOMAIN" 'bash -s' <<'STAGE7R'
set -e
cd /etc/vpn-chain
if vpn-chain --state state.json exit list | grep -q "^$NAME[[:space:]]"; then
    echo "выход $NAME уже зарегистрирован — exit add пропущен"
    rm -f /run/vpn-chain-register-link
else
    # ссылка лежала в файле 0600 на самом RU
    LINK=$(cat /run/vpn-chain-register-link)
    rm -f /run/vpn-chain-register-link
    vpn-chain --state state.json exit add "$NAME" --force reality --vless "$LINK"
    vpn-chain --state state.json render --config xray.json --unit vpn-chain-xray.service --lists lists.json
fi
# recover.json: ssh_hosts/public_urls (jq-мердж, файл 0600)
umask 077
touch recover.json; [ -s recover.json ] || echo '{"exits":{},"ssh_hosts":{},"public_urls":{}}' > recover.json
t=$(mktemp .recover.XXXXXX)
jq --arg n "$NAME" --arg h "root@$DOMAIN" --arg u "https://$DOMAIN/" '
  (.ssh_hosts // {}) as $sh | (.public_urls // {}) as $pu
  | .ssh_hosts = ($sh + {($n): $h}) | .public_urls = ($pu + {($n): $u})' recover.json > "$t"
mv -fT -- "$t" recover.json
# проверка пути с ретраем (после render софт-порты поднимаются не мгновенно)
ok=""
for i in 1 2 3; do
    sleep 5
    code=$(curl -s --noproxy '' --proxy "socks5h://127.0.0.1:$(jq -er --arg n "socks-$NAME-reality" '.inbounds[]|select(.tag==$n)|.port' xray.json)" --max-time 10 -o /dev/null -w '%{http_code}' https://api.openai.com/v1/models || echo 000)
    [ "$code" = 401 ] || [ "$code" = 200 ] && { ok=$code; break; }
done
if [ -z "$ok" ]; then
    echo "ОШИБКА: путь $NAME не отвечает через тестовый SOCKS (последний код $code)"; exit 1
fi
echo "выход $NAME зарегистрирован, проба: HTTP $ok"
STAGE7R
    log "регистрация завершена"
else
    log "Далее: подключи выход на RU (docs/exit-deploy.md §6: exit add --vless … , render, vpn-chain-test) и переключи TG WEB (runbook §7)."
fi
