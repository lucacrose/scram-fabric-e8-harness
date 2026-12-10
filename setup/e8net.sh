#!/usr/bin/env bash
# Resolve the OS name of a segment interface by MAC (fablib reports the MAC of
# every reserved interface; this avoids depending on predictable NIC naming).
# Usage after: source /opt/e8/e8_ifaces.env   (lines like MAC_to_attacker=aa:bb:..)
e8_iface() {
  local seg="$1" var mac
  var="MAC_${1//-/_}"   # segment to-scram -> MAC_to_scram (no dashes in shell names)
  mac="${!var:?no ${var} in e8_ifaces.env}"
  local ifname
  ifname=$(ip -o link | grep -i "$mac" | head -1 | awk -F': ' '{print $2}' | cut -d@ -f1)
  : "${ifname:?interface with MAC $mac not found}"
  echo "$ifname"
}

e8_iface_up6() {
  # bring a data interface up with one IPv6 /64, no SLAAC
  local ifname="$1" addr="$2"
  sysctl -qw "net.ipv6.conf.${ifname}.accept_ra=0" >/dev/null
  ip -6 addr flush dev "$ifname" scope global || true
  ip -6 addr add "${addr}/64" dev "$ifname"
  ip link set "$ifname" up
}
