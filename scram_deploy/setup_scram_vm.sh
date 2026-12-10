#!/usr/bin/env bash
# scram-vm: Docker + the exact Pass 20 SCRAM stack (f78a0a5 + lab delta), shipped
# as a tarball from the workstation (/opt/e8/scram-app.tgz), never via git.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env
CFG=/opt/e8/config/fabric.yaml

export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq --no-install-recommends docker.io docker-compose-v2 dnsmasq >/dev/null
systemctl enable --now docker

# Container DNS: the FABRIC management network filters 8.8.8.8/1.1.1.1 and only
# serves the site's IPv6 resolvers (resolvectl shows them on the mgmt NIC), but
# docker build containers live on the IPv4-only docker0 bridge. Proxy IPv4 :53
# on 172.17.0.1 through dnsmasq, which forwards to the site resolvers over v6.
# (Without this, builds die on "Temporary failure resolving deb.debian.org".)
MGMT=$(ip -6 route show default | awk '{print $5; exit}')
{
  echo "bind-interfaces"
  echo "listen-address=127.0.0.1,172.17.0.1"
  for s in $(resolvectl dns "$MGMT" | tr ' ' '\n' | grep -E '^[0-9a-fA-F:.]+$'); do
    echo "server=$s"
  done
} > /etc/dnsmasq.d/e8.conf
systemctl restart dnsmasq
printf '{\n  "dns": ["172.17.0.1"]\n}\n' > /etc/docker/daemon.json
systemctl restart docker

# Hard gate: container DNS must work before any image build depends on it.
docker run --rm redis:8.6 getent hosts deb.debian.org >/dev/null
echo "container DNS OK via dnsmasq(172.17.0.1)"

# Data NIC: parent for the ipvlan, but the host itself holds no data address.
nic=$(e8_iface to-scram)
ip -6 addr flush dev "$nic" scope global || true
ip link set "$nic" up

SCRAM_IP=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-scram']['scram_ip'])")
SEG_NET=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-scram']['subnet'])")

# Idempotent external network. Note: requesting only a v6 subnet makes docker
# auto-allocate the next free v4 pool -- scram_data stole 172.18.0.0/16, which
# compose.override.local.yml declares for scram_default ("Pool overlaps"). Pin
# our v4 side (unused elsewhere: bridge=172.17, scram_default=172.18) so the
# compose pools stay free; recreate the network if it predates this fix.
WANT_V4=172.20.0.0/16
if docker network inspect scram_data >/dev/null 2>&1; then
  cur=$(docker network inspect scram_data -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}')
  case " $cur " in
    *" $WANT_V4 "*) : ;;
    *) docker network disconnect -f scram_data scram-gobgp-1 2>/dev/null || true
       docker network rm scram_data ;;
  esac
fi
docker network inspect scram_data >/dev/null 2>&1 || \
  docker network create --driver ipvlan --ipv6 --subnet "$SEG_NET" --subnet "$WANT_V4" \
    -o parent="$nic" -o mode=l2 scram_data

# Deploy the app tree.
test -f /opt/e8/scram-app.tgz
sha256sum /opt/e8/scram-app.tgz | tee /opt/e8/scram-app.tgz.sha256
mkdir -p /opt/scram
tar -xzf /opt/e8/scram-app.tgz -C /opt/scram

# The fabric overlay lives in the harness repo, not in the app tarball.
cp /opt/e8/harness/scram_deploy/compose.fabric.yml /opt/scram/compose.fabric.yml

# 10 GB root (project cap, R-5): reclaim buildkit cache before (re)building and
# log free space so every attempt leaves disk evidence next to its outcome.
docker builder prune -f >/dev/null 2>&1 || true
docker image prune -f >/dev/null 2>&1 || true
echo "disk: $(df -h / | awk 'NR==2{print $4 " free of " $2}')"

cd /opt/scram
export CI_PROJECT_DIR=/opt/scram
docker compose -f compose.yml -f compose.override.local.yml -f compose.fabric.yml \
  up -d --build

# Gate P1 item 4 needs gobgp up before we ping router-vm from it.
for i in $(seq 1 60); do
  docker exec scram-gobgp-1 gobgp global >/dev/null 2>&1 && break
  sleep 5
done
docker exec scram-gobgp-1 gobgp global
echo "e8 scram setup done; gobgp data address $SCRAM_IP on ipvlan parent $nic"
