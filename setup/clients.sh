#!/usr/bin/env bash
# clients-vm: one data NIC per attack-side network, each moved into its own
# network namespace (attacker, innocent). Two namespaces share one kernel clock,
# which is what keeps the client-side clock single-domain (GOAL.md s12).
# Inside a fresh netns there is no default route at all, so 2001:db8::/32 can
# only be reached via the segment's router (no eth0 short-circuit).
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env
CFG=/opt/e8/config/fabric.yaml

# Segment names carry dashes: map them to underscore vars.
eval "$(python3 - "$CFG" <<'PY'
import sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
for seg in cfg["nodes"]["clients"]["nics"]:
    s = cfg["segments"][seg]
    v = seg.replace("-", "_")
    print(f'GW_{v}="{s["router_ip"]}"')
    print(f'HOST_{v}="{s["host_ip"]}"')
    print(f'NETNS_{v}="{s["netns"]}"')
PY
)"

for seg in $(python3 -c "import sys,yaml;print(' '.join(yaml.safe_load(open('$CFG'))['nodes']['clients']['nics']))"); do
  v="${seg//-/_}"
  nic=$(e8_iface "$seg")
  nsvar="NETNS_$v"; ns="${!nsvar}"
  hvar="HOST_$v";   haddr="${!hvar}"
  gvar="GW_$v";     gw="${!gvar}"
  ip netns add "$ns" 2>/dev/null || true
  # idempotent: the NIC may already sit in the namespace from a re-run
  if ! ip netns exec "$ns" ip link show "$nic" >/dev/null 2>&1; then
    ip link set "$nic" netns "$ns"
  fi
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" sysctl -qw "net.ipv6.conf.${nic}.accept_ra=0" >/dev/null
  ip netns exec "$ns" ip -6 addr flush dev "$nic" scope global || true
  ip netns exec "$ns" ip -6 addr add "${haddr}/64" dev "$nic"
  ip netns exec "$ns" ip -6 link set "$nic" up
  ip netns exec "$ns" ip -6 route replace 2001:db8::/32 via "$gw" dev "$nic"
  echo "netns $ns: $nic up, ${haddr}/64, 2001:db8::/32 via $gw"
done
echo "e8 clients setup done"
