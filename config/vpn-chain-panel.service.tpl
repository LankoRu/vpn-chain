[Unit]
Description=vpn-chain: управляющая панель входа (M9)
Documentation=file:///usr/local/share/doc/panel.md
After=vpn-chain-xray.service
Wants=vpn-chain-xray.service

[Service]
Type=simple
# Панель только читает: статус перебора из снимка в /run/vpn-chain, факты из
# `xray api` на loopback, направление запросов из access-лога Xray.
# Наружу не слушает — доступ через nginx на 443 с auth_basic (docs/panel.md).
# --bind/--api/--xray по умолчанию: 127.0.0.1:8787, 127.0.0.1:10085, xray.
ExecStart=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json panel serve
# /run/vpn-chain — снимок контроллера, /var/log/vpn-chain — access-лог (0700,
# в нём адреса клиентов). Каталог создаётся до старта: xray открывает файл
# лога при запуске и падает без каталога.
RuntimeDirectory=vpn-chain
RuntimeDirectoryMode=0700
# /run/vpn-chain — общий для панели и fallback: снимок перебора пишет fallback.
# Без Preserve рестарт панели удаляет файл, и до следующего тика fallback
# (до 30 с) панель показывает «снимка перебора нет».
RuntimeDirectoryPreserve=yes
LogsDirectory=vpn-chain
LogsDirectoryMode=0700
Restart=always
RestartSec=5
# Один браузер с опросом раз в 2 с; лимиты — чтобы панель не съела слабый вход.
CPUQuota=15%
MemoryMax=96M
Nice=10
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=read-only
# Смена force пишет намерение в /etc/vpn-chain/state.json, поэтому /etc не
# переводим в read-only (ProtectSystem=full ломал бы запись состояния).
ReadWritePaths=/run/vpn-chain /var/log/vpn-chain /etc/vpn-chain

[Install]
WantedBy=multi-user.target
