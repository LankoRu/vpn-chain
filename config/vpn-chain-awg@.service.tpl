[Unit]
Description=vpn-chain: AWG-интерфейс %i (userspace amneziawg-go)
Documentation=file:///usr/local/share/doc/vpn-chain/awg.md
After=network-online.target
Wants=network-online.target
Before=xray.service

[Service]
Type=simple
# Интерфейс создаёт amneziawg-go (userspace TUN, kernel-visible → nft работает).
ExecStart=/usr/local/bin/amneziawg-go -f %i
# Конфиг, адреса, маршрутизация и nft-правила — из state.json.
ExecStartPost=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json awg-setup %i
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
