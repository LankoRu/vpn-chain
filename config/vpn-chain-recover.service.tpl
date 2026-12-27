[Unit]
Description=vpn-chain: детерминированный восстановитель выходов (M7)
Documentation=file:///usr/local/share/doc/vpn-chain/recover.md
After=vpn-chain-xray.service vpn-chain-fallback.service
Wants=vpn-chain-xray.service

[Service]
Type=simple
# Диагностика + лестница ротации chain-инбаундов через recover.json
# (ssh_hosts/public_urls/notify). По умолчанию включай после dry-run.
ExecStart=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json recover run
Nice=10
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
