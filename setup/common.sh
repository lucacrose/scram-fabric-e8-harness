#!/usr/bin/env bash
# Common base for every E8 VM. Idempotent; safe to re-run.
# Usage: sudo bash setup/common.sh <role>
set -euo pipefail

ROLE="${1:?usage: common.sh <role>}"
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
  chrony python3 python3-yaml git curl jq tcpdump iproute2 \
  iputils-ping traceroute6 hping3 >/dev/null

hostnamectl set-hostname "e8-${ROLE}"

# Clock discipline (Gate P2-F): FABRIC site NTP plus internet stratum-1.
# Ubuntu's chrony reads /etc/chrony/conf.d/*.conf in addition to its defaults.
if [ ! -f /etc/chrony/conf.d/e8.conf ]; then
  mkdir -p /etc/chrony/conf.d
  cat > /etc/chrony/conf.d/e8.conf <<'EOF'
server time.google.com iburst
server 1.fabric.ncaddr.net iburst
server pool.ntp.org iburst
EOF
  systemctl restart chrony
fi

# Data NICs are point-to-point L2 segments: no router advertisements anywhere.
cat > /etc/sysctl.d/99-e8-ra-off.conf <<'EOF'
net.ipv6.conf.default.accept_ra=0
net.ipv6.conf.all.accept_ra=0
EOF
sysctl -q --system >/dev/null

mkdir -p /opt/e8
echo "e8 common setup done for $ROLE"
