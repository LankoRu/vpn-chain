[Unit]
Description=vpn-chain: контроллер перебора протоколов выходов (M6.5)
Documentation=file:///usr/local/share/doc/vpn-chain/fallback.md
After=vpn-chain-xray.service
Wants=vpn-chain-xray.service

[Service]
Type=simple
# Пробует пути через тестовые SOCKS и фиксирует выбор override'ом
# балансировщика (xray api bo) без рестарта xray.
ExecStart=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json fallback run
# снимок состояния для панели: /run/vpn-chain/fallback-status.json
RuntimeDirectory=vpn-chain
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
Nice=10
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
