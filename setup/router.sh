#!/usr/bin/env bash
# router-vm: Linux forwarding + gobgpd + e8-enforce (router_kind: linux-nft).
# FRR FlowSpec PBR is unfixable in every Ubuntu 24.04 packaging of FRR
# (ledger R-15: 8.4.4 zebra SIGABRTs on install; 9.1/10.0 zebra lacks any
# netfilter linkage), so the router is gobgpd (version-parity with SCRAM's
# gobgp image) plus the e8-enforce agent mirroring the RIB into nft/blackholes.
# Prereq: setup/common.sh already ran. Reads /opt/e8/e8_ifaces.env, /opt/e8/config/fabric.yaml.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env

export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq --no-install-recommends nftables ipset iptables python3-yaml curl >/dev/null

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

# gobgpd 4.8.0: same version family as the scram-gobgp image, so both ends of
# the iBGP flowspec session behave identically (ledger R-15 lesson: v4 assets
# are tarballs named gobgp_<ver>_linux_amd64.tar.gz containing gobgp+gobgpd).
GOBGP_VER=4.8.0
if [ ! -x /usr/local/bin/gobgpd ]; then
  curl -fL --connect-timeout 20 -o /tmp/gobgp.tgz \
    "https://github.com/osrg/gobgp/releases/download/v${GOBGP_VER}/gobgp_${GOBGP_VER}_linux_amd64.tar.gz"
  tar -xzf /tmp/gobgp.tgz -C /usr/local/bin gobgp gobgpd
  chmod +x /usr/local/bin/gobgp /usr/local/bin/gobgpd
fi

mkdir -p /opt/e8/gobgp /opt/e8/enforce
install -m 644 enforce/e8_enforce.py /opt/e8/enforce/e8_enforce.py
python3 -m py_compile /opt/e8/enforce/e8_enforce.py

python3 - "$CFG" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
bgp, nbr = cfg["bgp"], cfg["segments"]["to-scram"]["scram_ip"]
open("/opt/e8/gobgp/gobgp.toml", "w").write(f'''[global.config]
    as = {bgp["local_as"]}
    router-id = "{bgp["router_id"]}"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "{nbr}"
    peer-as = {bgp["local_as"]}
  [neighbors.timers.config]
    connect-retry = 5
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-flowspec"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
''')
PY

cat > /etc/systemd/system/e8-gobgp.service <<'EOF'
[Unit]
Description=E8 gobgpd (router_kind linux-nft)
After=network-online.target

[Service]
ExecStart=/usr/local/bin/gobgpd -f /opt/e8/gobgp/gobgp.toml
Restart=always
RestartSec=2
StandardOutput=journal

[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/e8-enforce.service <<'EOF'
[Unit]
Description=E8 enforce agent (router_kind linux-nft)
After=e8-gobgp.service
Requires=e8-gobgp.service

[Service]
ExecStart=/usr/bin/python3 /opt/e8/enforce/e8_enforce.py
Restart=always
RestartSec=2
StandardOutput=journal

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable e8-gobgp e8-enforce >/dev/null 2>&1
systemctl restart e8-gobgp e8-enforce

sleep 10
/usr/local/bin/gobgp neigh || true
/usr/local/bin/gobgp global rib -a ipv6-flowspec || true
echo "e8 router setup done (linux-nft); interfaces:${IFACES}"
