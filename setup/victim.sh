#!/usr/bin/env bash
# victim-vm: E3 victim service (TCP 22 banner, TCP 80 web, UDP 53 echo -
# rover/victim.py, byte-identical to the E3 baseline) inside netns `victim`,
# with the data NIC moved into it.
#
# Two reasons, both found live on FABRIC:
#  1. host sshd already listens on [::]:22, so victim.py's banner listener
#     dies with EADDRINUSE and F-A would talk to sshd instead of the victim
#     banner. In the lab victim.py ran in a container, which solved this;
#     a netns is the FABRIC equivalent (processes stay visible to pkill).
#  2. the host keeps its management DHCP default route; replying to data
#     sources through it black-holes the return path. With the data NIC in
#     the netns, the netns only ever learns data-plane routes.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env
CFG=/opt/e8/config/fabric.yaml

var="MAC_to_victim"; mac="${!var:?no MAC_to_victim in e8_ifaces.env}"
addr=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-victim']['host_ip'])")
gw=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-victim']['router_ip'])")

# Idempotent netns + NIC move. After a previous run the NIC lives in the
# netns, so host-side MAC lookup can fail: look inside first.
ip netns list | grep -qw victim || ip netns add victim
nic=$(ip netns exec victim ip -o link | grep -i "$mac" | head -1 | awk -F': ' '{print $2}' | cut -d@ -f1 || true)
if [ -z "$nic" ]; then
  nic=$(ip -o link | grep -i "$mac" | head -1 | awk -F': ' '{print $2}' | cut -d@ -f1)
  : "${nic:?interface with MAC $mac not found on host or in netns victim}"
  ip addr flush dev "$nic" 2>/dev/null || true
  ip link set "$nic" netns victim
fi

ip netns exec victim ip link set lo up 2>/dev/null || true
ip netns exec victim sysctl -qw net.ipv6.conf.all.forwarding=0 >/dev/null
ip netns exec victim ip -6 addr flush dev "$nic" scope global || true
ip netns exec victim ip -6 addr add "${addr}/64" dev "$nic"
ip netns exec victim ip link set "$nic" up
ip netns exec victim ip -6 route replace 2001:db8::/32 via "$gw" dev "$nic"

mkdir -p /opt/e8/victim
cp -f /opt/e8/victim_src/victim.py /opt/e8/victim/victim.py

cat > /etc/systemd/system/e8-victim.service <<'EOF'
[Unit]
Description=E8 victim service (TCP22 banner, TCP80 web, UDP53 echo) in netns victim
After=network-online.target

[Service]
ExecStart=/usr/sbin/ip netns exec victim /usr/bin/python3 /opt/e8/victim/victim.py
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable e8-victim
# enable --now is a no-op when the (old, host-netns) instance is still active;
# restart unconditionally so the new ExecStart (ip netns exec) actually runs.
# systemd kills the `ip netns exec` wrapper, and the inner python lags it:
# a bind-once server would then lose :80 to EADDRINUSE forever, so pre-kill
# every previous victim.py and wait for the ports to actually free.
pkill -f '/opt/e8/victim/victim.py' 2>/dev/null || true
for i in $(seq 1 60); do
  # count listeners AND TIME_WAIT sockets on the served ports: victim.py's web
  # listener lacks SO_REUSEADDR, so a restart inside the 60s TIME_WAIT window
  # loses :80 to EADDRINUSE (hit live after smoke HTTP probes).
  busy=$(ip netns exec victim ss -tan 2>/dev/null | grep -cE ':22 |:80 |:8080 ' || true)
  [ "${busy:-0}" -eq 0 ] && break
  sleep 1
done
systemctl restart e8-victim
sleep 2
systemctl is-active e8-victim

# Hard gate: the banner and web ports must be held by victim.py, not sshd.
# Bind can lag the restart by a couple of seconds, so wait. No `grep -q` here:
# with pipefail, grep -q exiting early can SIGPIPE `ss` and turn a passing
# check into a spurious failure. Capture once, match with case. Do NOT
# self-heal-restart inside this loop: (found live) each extra restart killed a
# freshly-bound victim.py and the retry then raced the just-created sockets,
# so the loop manufactured the very failure it was trying to fix.
ok=0
for i in $(seq 1 30); do
  lst=$(ip netns exec victim ss -ltn)
  case "$lst" in
    *":22 "*":80 "*|*":80 "*":22 "*) ok=1; break ;;
  esac
  sleep 1
done
if [ "$ok" != 1 ]; then
  echo "victim listeners missing in netns:"; ip netns exec victim ss -ltnp; exit 1
fi
echo "e8 victim setup done: netns victim, $nic ($addr), default-data via $gw"
