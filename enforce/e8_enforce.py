#!/usr/bin/env python3
"""e8-enforce: router-vm enforcement agent for the linux-nft pivot.

Why this exists: FRR's FlowSpec PBR install does not work in ANY Ubuntu 24.04
packaging of FRR (ledger R-15: Ubuntu frr 8.4.4 zebra SIGABRTs on install;
deb.frrouting.org 9.1.3 and 10.0.5 carry no netfilter linkage - libip4tc/
libmnl/libnftnl absent from `ldd` - so entries sit "not installed in PBR").
The router side is therefore gobgp + this agent (plan pivot rule,
router_kind: "linux-nft"). SCRAM itself is untouched: it still speaks
iBGP/FlowSpec to 2001:db8:ff::1 exactly as in the FRR design.

Polls the router-side gobgp global RIB and mirrors it into kernel state:
  ipv6-flowspec NLRI (drop semantics)                -> nft forward drop rule
  ipv6-unicast route with nexthop == rtbh_next_hop   -> blackhole route
Withdrawals remove the state on the next poll (SCRAM expirations and DELETE
retract the path, so removal is automatic). State is namespaced:
nft table inet e8_fs; blackhole routes only for prefixes present in the RIB.

Logs one line per change to stdout (journalctl -u e8-enforce).
"""
from __future__ import annotations

import json
import subprocess
import sys
import time

CFG_PATH = "/opt/e8/config/fabric.yaml"
NF_TABLE = "e8_fs"
POLL_S = 0.5

# flowspec component types (RFC 5575)
T_DST, T_SRC, T_PROTO, T_PORT, T_DPORT, T_SPORT = 1, 2, 3, 4, 5, 6
PROTONAME = {1: "icmp", 6: "tcp", 17: "udp"}


def sh(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, shell=True, capture_output=True, text=True)


def log(msg: str) -> None:
    print(msg, flush=True)


def rib(afi: str) -> dict:
    """gobgp global RIB for one AFI as {network-key: [paths...]}."""
    p = sh(f"gobgp -j global rib -a {afi}")
    out = (p.stdout or "").strip()
    if not out:
        return {}
    try:
        return json.loads(out)
    except json.JSONDecodeError as e:
        log(f"rib {afi}: JSON parse error: {e}")
        return {}


def flowspec_rules(paths: list) -> str:
    """nft rule text for one flowspec entry (equality operators only).

    SCRAM only ever emits drop (rate 0) entries; anything else is logged and
    enforced as drop to match the experiment's block semantics, loudly.
    """
    comp = {c["type"]: c["value"] for c in paths[0]["nlri"]["value"]}
    terms, unsupported = [], []
    if T_SRC in comp:
        terms.append(f"ip6 saddr {comp[T_SRC]['prefix']}")
    if T_DST in comp:
        terms.append(f"ip6 daddr {comp[T_DST]['prefix']}")
    for t in (T_PROTO, T_PORT, T_DPORT, T_SPORT):
        if t not in comp:
            continue
        for item in comp[t]:
            if not item["op"] & 0x80:  # equality bit
                unsupported.append(f"type{t} op{item['op']}")
                continue
            v = item["value"]
            if t == T_PROTO:
                terms.append(f"meta l4proto {PROTONAME.get(v, v)}")
            elif t == T_DPORT:
                terms.append(f"tcp dport {v}")
            elif t == T_SPORT:
                terms.append(f"tcp sport {v}")
            else:  # T_PORT matches either end
                terms.append(f"tcp dport {v} tcp sport {v}")
    if unsupported:
        log(f"flowspec: unsupported operators {unsupported} (enforcing rest)")
    actions = [c for a in paths[0].get("attrs", []) if a.get("type") == 16
               for c in a.get("value", [])]
    if any(a.get("type") != 128 or a.get("rate", 0) != 0 for a in actions):
        log(f"flowspec: non-drop action {actions} - enforcing drop")
    return " ".join(terms + ["counter drop"])


def apply_nft(rules: list[str]) -> None:
    """Atomic full-table swap: destroy+create in ONE nft batch (no gap)."""
    body = "\n".join(f"        {r}" for r in rules)
    table = (f"table inet {NF_TABLE} {{\n"
             f"  chain forward {{\n"
             f"    type filter hook forward priority 0; policy accept;\n"
             f"{body}\n  }}\n}}\n")
    p = subprocess.run(["nft", "-f", "-"], input=f"destroy table inet {NF_TABLE}\n{table}",
                       text=True, capture_output=True)
    if p.returncode:  # first time: table does not exist yet, destroy fails
        p = subprocess.run(["nft", "-f", "-"], input=table, text=True,
                           capture_output=True)
    if p.returncode:
        log(f"nft apply failed rc={p.returncode}: {p.stderr.strip()}")
    else:
        log(f"nft table {NF_TABLE} set: {len(rules)} rule(s)")


def blackholes() -> set[str]:
    out = sh("ip -6 route show table all | grep blackhole").stdout or ""
    return {l.split()[1] for l in out.splitlines() if l.startswith("blackhole")}


def norm(pfx: str) -> str:
    """iproute2 omits the redundant /128 when printing v6 routes."""
    return pfx[:-4] if pfx.endswith("/128") else pfx


def sync_flowspec() -> str:
    data = rib("ipv6-flowspec")
    rules = []
    for key, paths in data.items():
        if not paths:
            continue
        rules.append(flowspec_rules(paths))
    sig = "|".join(sorted(rules))
    return sig


def sync_unicast(applied: set[str]) -> set[str]:
    cfg = None
    try:
        import yaml
        cfg = yaml.safe_load(open(CFG_PATH))
        rtbh_nh = cfg["bgp"]["rtbh_next_hop"]
    except Exception as e:  # noqa: BLE001
        log(f"config error: {e}")
        return applied
    wanted = set()
    for key, paths in rib("ipv6").items():
        if not paths:
            continue
        p = paths[0]
        nh = p.get("nexthop") or next(
            (a.get("nexthop") for a in p.get("attrs", []) if a.get("type") == 14),
            "")
        pfx = p["nlri"].get("prefix") or key
        if nh == rtbh_nh:
            wanted.add(norm(pfx))
    for pfx in sorted(wanted - applied):
        if sh(f"ip -6 route replace blackhole {pfx}").returncode == 0:
            log(f"blackhole added: {pfx}")
    for pfx in sorted(applied - wanted):
        if pfx in blackholes() and sh(f"ip -6 route del blackhole {pfx}").returncode == 0:
            log(f"blackhole removed: {pfx}")
    return wanted


def main() -> int:
    # The RTBH next-hop itself must always resolve to a blackhole on this
    # router (under FRR this came from frr.conf; the agent owns it now).
    rtbh_nh = ""
    try:
        import yaml
        rtbh_nh = yaml.safe_load(open(CFG_PATH))["bgp"]["rtbh_next_hop"]
        if sh(f"ip -6 route replace blackhole {rtbh_nh}/128").returncode == 0:
            log(f"blackhole installed: {rtbh_nh}/128")
    except Exception as e:  # noqa: BLE001
        log(f"rtbh static error: {e}")
    last_sig = None
    # adopt blackholes left by a previous agent run (minus the rtbh static)
    applied_rtbh: set[str] = blackholes() - {norm(rtbh_nh)}
    first = True
    while True:
        try:
            sig = sync_flowspec()
            if first or sig != last_sig:
                apply_nft([r for r in sig.split("|") if r])
                last_sig = sig
            applied_rtbh = sync_unicast(applied_rtbh)
            first = False
        except Exception as e:  # noqa: BLE001
            log(f"enforce loop error: {e}")
        time.sleep(POLL_S)


if __name__ == "__main__":
    sys.exit(main())
