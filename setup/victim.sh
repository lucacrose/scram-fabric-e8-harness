#!/usr/bin/env bash
# victim-vm: data NIC addressing + the E3 victim service (TCP 22 banner, TCP 80
# web page, UDP 53 echo - rover/victim.py, byte-identical to the E3 baseline).
# victim.py binds 22/80/53 directly, so it runs as root under systemd.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env
CFG=/opt/e8/config/fabric.yaml

nic=$(e8_iface to-victim)
addr=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-victim']['host_ip'])")
e8_iface_up6 "$nic" "$addr"

mkdir -p /opt/e8/victim
cp -f /opt/e8/victim_src/victim.py /opt/e8/victim/victim.py

cat > /etc/systemd/system/e8-victim.service <<'EOF'
[Unit]
Description=E8 victim service (TCP22 banner, TCP80 web, UDP53 echo)
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/e8/victim/victim.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now e8-victim
sleep 1
systemctl is-active e8-victim
echo "e8 victim setup done on $nic ($addr)"
