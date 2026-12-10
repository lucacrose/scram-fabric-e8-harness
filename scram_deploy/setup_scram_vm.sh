#!/usr/bin/env bash
# scram-vm: Docker + the exact Pass 20 SCRAM stack (f78a0a5 + lab delta), shipped
# as a tarball from the workstation (/opt/e8/scram-app.tgz), never via git.
set -euo pipefail
cd "$(dirname "$0")/.."
source setup/e8net.sh
source /opt/e8/e8_ifaces.env
CFG=/opt/e8/config/fabric.yaml

export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq --no-install-recommends docker.io docker-compose-v2 >/dev/null
systemctl enable --now docker

# The VM's resolv.conf points at the systemd-resolved stub (127.0.0.53), which
# docker build containers cannot reach -> "Temporary failure resolving
# deb.debian.org" mid-build. Give the daemon real resolvers (reachable from the
# FABRIC management network) before any build runs.
if [ ! -f /etc/docker/daemon.json ]; then
  mkdir -p /etc/docker
  printf '{\n  "dns": ["8.8.8.8", "1.1.1.1"]\n}\n' > /etc/docker/daemon.json
  systemctl restart docker
fi

# Data NIC: parent for the ipvlan, but the host itself holds no data address.
nic=$(e8_iface to-scram)
ip -6 addr flush dev "$nic" scope global || true
ip link set "$nic" up

SCRAM_IP=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-scram']['scram_ip'])")
SEG_NET=$(python3 -c "import sys,yaml;print(yaml.safe_load(open('$CFG'))['segments']['to-scram']['subnet'])")

# Idempotent external network.
docker network inspect scram_data >/dev/null 2>&1 || \
  docker network create --driver ipvlan --ipv6 --subnet "$SEG_NET" \
    -o parent="$nic" -o mode=l2 scram_data

# Deploy the app tree.
test -f /opt/e8/scram-app.tgz
mkdir -p /opt/scram
tar -xzf /opt/e8/scram-app.tgz -C /opt/scram

# The fabric overlay lives in the harness repo, not in the app tarball.
cp /opt/e8/harness/scram_deploy/compose.fabric.yml /opt/scram/compose.fabric.yml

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
