[Unit]
Description=Ежедневное обновление списков vpn-chain

[Timer]
OnCalendar=daily
Persistent=true

[Install]
WantedBy=timers.target
