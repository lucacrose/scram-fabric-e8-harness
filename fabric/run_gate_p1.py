"""Gate P1: slice + L2 connectivity evidence (plan section 3).

    python run_gate_p1.py [--slice scram-e8-a]

Writes JSON evidence to SCRAM experiment/results/raw/e8/ and prints one PASS/FAIL
line per checklist item. Exit code 0 only if every item passes.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import E8Session, cfg, log  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    args = ap.parse_args(argv)

    c = cfg()
    sess = E8Session(args.slice)
    results: list[dict] = []

    def check(item: str, ok: bool, evidence: str) -> None:
        results.append({"item": item, "ok": bool(ok), "evidence": evidence.strip()})
        print(f"[{'PASS' if ok else 'FAIL'}] {item}")

    # 1. every VM reachable over management SSH
    for role, node in sess.nodes.items():
        out, _ = sess.run(node, "echo ok", timeout=30)
        check(f"ssh {role}-vm ({node.get_site()})", out.strip() == "ok", out + _)

    # 2. router forwards IPv6
    out, _ = sess.run(sess.nodes["router"], "sysctl -n net.ipv6.conf.all.forwarding", timeout=30)
    check("router-vm net.ipv6.conf.all.forwarding=1", out.strip() == "1", out)

    # 3. client namespaces reach the victim through router-vm
    victim_ip = c["segments"]["to-victim"]["host_ip"]
    for seg, netns in (("to-attacker", "attacker"), ("to-legit", "innocent")):
        gw = c["segments"][seg]["router_ip"]
        out, err = sess.run(
            sess.nodes["clients"],
            f"ip netns exec {netns} ping -6 -c 3 -W 2 {victim_ip}", timeout=60)
        loss = re.search(r"(\d+)% packet loss", out)
        ok = loss is not None and loss.group(1) == "0"
        check(f"netns {netns}: ping6 {victim_ip} 0% loss", ok, out or err)
        out, err = sess.run(
            sess.nodes["clients"],
            f"ip netns exec {netns} traceroute6 -n -w 2 -m 4 {victim_ip}", timeout=60)
        check(f"netns {netns}: traceroute6 via {gw}", gw in out, out or err)

    # 4. gobgp container on the control segment. The gobgp image is distroless
    # (no sh/ping), so path evidence comes from router-vm pinging the ipvlan
    # address, control-plane liveness from `gobgp global`, and the session
    # state from gobgp itself ("Establ", truncated form in its table output).
    scram_ip = c["segments"]["to-scram"]["scram_ip"]
    router_ip = c["segments"]["to-scram"]["router_ip"]
    out, err = sess.run(
        sess.nodes["scram"], "docker exec scram-gobgp-1 gobgp global", timeout=60)
    check("gobgp container control plane up", "AS:" in (out + err), (out + err)[:300])
    out, err = sess.run(
        sess.nodes["router"], f"ping -6 -c 3 -W 2 {scram_ip}", timeout=60)
    check(f"router-vm -> gobgp data addr {scram_ip} 0% loss",
          "0% packet loss" in out, (out or err)[:400])
    out, err = sess.run(sess.nodes["scram"], "docker exec scram-gobgp-1 gobgp neigh", timeout=60)
    check(f"gobgp session to {router_ip} Established",
          router_ip in out and "Establ" in out, (out + err)[:600])

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = Path.home() / "Documents/Code/Github/SCRAM/experiment/results/raw/e8" / \
        f"gate_p1_{args.slice}_{stamp}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps({"utc": stamp, "slice": args.slice, "checks": results}, indent=2),
                    encoding="utf-8")
    log(f"evidence -> {dest}")
    return 0 if all(r["ok"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
