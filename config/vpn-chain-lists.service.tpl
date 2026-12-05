[Unit]
Description=vpn-chain: обновление списков блокировок, RU-сегмента и geodata
Documentation=file:///usr/local/share/doc/vpn-chain/lists.md
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/vpn-chain --state /etc/vpn-chain/state.json update \
    --lists-path /etc/vpn-chain/lists.json \
    --assets-dir /usr/local/share/xray \
    --config /etc/vpn-chain/xray.json \
    --unit xray \
    --xray /usr/local/bin/xray
