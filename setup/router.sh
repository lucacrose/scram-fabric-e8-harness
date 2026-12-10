#!/usr/bin/env bash
# router-vm: Linux forwarding + FRR (bgpd+zebra) with FlowSpec kernel install.
# Prereq: setup/common.sh already ran. Reads /opt/e8/e8_ifaces.env, /opt/e8/config/fabric.yaml.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env

export DEBIAN_FRONTEND=noninteractive
# ipset/iptables are mandatory: FRR's zebra programs FlowSpec through them, and
# the docs warn installation fails *silently* if they are missing.
apt-get install -y -qq --no-install-recommends frr ipset iptables nftables >/dev/null

# Only zebra + bgpd.
sed -i -E 's/^(zebra|bgpd)=no/\1=yes/' /etc/frr/daemons
grep -q '^zebra=yes' /etc/frr/daemons && grep -q '^bgpd=yes' /etc/frr/daemons
# Ubuntu ships /etc/frr/debian.conf with frr="no" (legacy-frr guard); the unit
# refuses to start until it says yes (frr-priority does this on Debian, and that
# package is not in the 24.04 archive, so set it directly).
if [ -f /etc/frr/debian.conf ]; then
  sed -i -E 's/^frr=.*/frr=yes/' /etc/frr/debian.conf
fi

sysctl -qw net.ipv6.conf.all.forwarding=1 >/dev/null
sysctl -qw net.ipv6.conf.default.forwarding=1 >/dev/null

CFG=/opt/e8/config/fabric.yaml

# Address the four data interfaces from fabric.yaml (router_ip per segment).
# Segment names carry dashes, which are illegal in shell variable names, so the
# generated block uses underscores and the loop maps each segment to its var.
eval "$(python3 - "$CFG" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
for seg in cfg["nodes"]["router"]["nics"]:
    s = cfg["segments"][seg]
    v = seg.replace("-", "_")
    print(f'IP_{v}="{s["router_ip"]}"')
PY
)"
IFACES=""
for seg in $(python3 -c "import sys,yaml;print(' '.join(yaml.safe_load(open('$CFG'))['nodes']['router']['nics']))"); do
  ipvar="IP_${seg//-/_}"
  addr="${!ipvar}"
  nic=$(e8_iface "$seg")
  e8_iface_up6 "$nic" "$addr"
  IFACES="$IFACES $seg=$nic"
done

# Generate frr.conf from the single source of truth, then start FRR.
python3 fabric/gen_frr_conf.py "$CFG" --ifaces "${IFACES# }" --out /etc/frr/frr.conf
chmod 640 /etc/frr/frr.conf; chown frr:frr /etc/frr/frr.conf
systemctl restart frr

sleep 5
vtysh -c "show bgp summary" || true
echo "e8 router setup done; interfaces:${IFACES}"
