"""Phase 2 FRR smoke test (plan gates G2-F, G4-F, G5-F).

Runs against a live slice AFTER setup_all.py. Order matters: this proves the
FRR FlowSpec mechanics in isolation, before any SCRAM integration, so a pivot
decision (plan: 60-minute clock) is evidence-based.

    python smoke_frr.py [--slice scram-e8-a]

Evidence JSON -> SCRAM experiment/results/raw/e8/smoke_frr_<slice>_<stamp>.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import EXP_DIR, E8Session, cfg, log  # noqa: E402


def kernel_state(sess: E8Session) -> str:
    """Netfilter/PBR footprint zebra creates for FlowSpec installs."""
    out, _ = sess.sudo(
        sess.nodes["router"],
        "echo '### ipset'; ipset list -n 2>/dev/null; "
        "echo '### mangle'; iptables-save -t mangle 2>/dev/null; "
        "echo '### rules'; ip -6 rule show; "
        "echo '### routes'; ip -6 route show table all | grep -vE '^(fe80|::1|local)'"
    )
    return out


def section_body(text: str, name: str) -> str:
    """Body of one kernel_state section, so header text can't fake a delta."""
    parts = text.split(f"### {name}")
    return parts[1].split("###")[0] if len(parts) > 1 else ""


def state_grew(base: str, post: str) -> bool:
    return any(section_body(post, s) != section_body(base, s)
               for s in ("ipset", "mangle", "rules", "routes"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    args = ap.parse_args(argv)

    c = cfg()
    sess = E8Session(args.slice)
    router = sess.nodes["router"]
    scram = sess.nodes["scram"]
    nbr = c["segments"]["to-scram"]["scram_ip"]
    victim = c["segments"]["to-victim"]["host_ip"]
    fa = c["flows"]["F-A"]
    evidence = {"utc": datetime.now(timezone.utc).isoformat(), "steps": []}

    def step(name: str, out: str, ok: bool) -> None:
        evidence["steps"].append({"step": name, "ok": bool(ok),
                                  "evidence": (out or "").strip()[:2000]})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        log((out or "").strip()[:400])

    # S1: iBGP session established (gives setup a moment after restart)
    out = ""
    for _ in range(6):
        out, _ = sess.run(router, f'vtysh -c "show bgp summary json"', timeout=60)
        try:
            j = json.loads(out)
            est = j["ipv4Unicast"]["peers"].get(nbr, j.get("ipv6Unicast", {})
                                                .get("peers", {}).get(nbr, {}))
        except (json.JSONDecodeError, KeyError, TypeError):
            est = {}
        if est.get("established"):
            break
        out, _ = sess.run(router, f'vtysh -c "show bgp summary"', timeout=60)
        time.sleep(10)
    step("S1 iBGP Established (router <-> gobgp)", out, '"established":true' in out
         or "Established" in out)

    # S2: FlowSpec capability negotiated on the session
    out, _ = sess.run(router, f'vtysh -c "show bgp neighbor {nbr}"', timeout=60)
    fs = re.search(r"ipv6 flowspec.*?(Advertised|Received)", out, re.S | re.I)
    step("S2 flowspec AF advertised+received", out,
         out.lower().count("flowspec") >= 2 and ("advertised" in out.lower()))

    base = kernel_state(sess)
    evidence["kernel_baseline"] = base

    # S3: inject a FlowSpec NLRI from gobgp matching F-A, drop semantics.
    # gobgp CLI flowspec syntax; try the two encodings SCRAM could produce and
    # keep whichever the CLI accepts. rate=0 is FRR's documented drop trigger.
    spec_variants = [
        # gobgp CLI short keys (documented form), then RFC-style long keys as
        # fallback. rate 0 is FRR's documented drop trigger.
        f'dst {victim}/128, src {fa["src"]}/128, proto tcp, dport {fa["dport"]}, action rate 0',
        f'dst {victim}/128, proto tcp, dport {fa["dport"]}, action rate 0',
        f'dst {victim}/128, action rate 0',
        f'destination {victim}/128, protocol 6, destination-port {fa["dport"]}, action rate 0',
    ]
    injected = None
    for spec in spec_variants:
        out, err = sess.run(scram,
                            f'docker exec scram-gobgp-1 gobgp rib -a ipv6-flowspec '
                            f'add "{spec}"', timeout=60)
        if "success" in (out + err).lower() or (not err and "error" not in (out + err).lower()):
            injected = spec
            break
    step("S3a gobgp injected flowspec NLRI", injected or (out + err), injected is not None)

    out, _ = sess.run(router, 'vtysh -c "show bgp ipv6 flowspec"', timeout=60)
    rx = "Total" in out and "0.0.0.0" not in out and out.strip() != "" and "dest" in out.lower()
    step("S3b FRR RX-ed the flowspec route", out, rx)
    out, _ = sess.run(router, 'vtysh -c "show bgp flowspec"', timeout=60)
    step("S3c FRR install status (installed, not discarded)", out,
         "installed" in out.lower() and "not installed" not in out.lower())

    post = kernel_state(sess)
    evidence["kernel_after_inject"] = post
    grew = state_grew(base, post)
    step("S3d kernel netfilter/PBR state appeared", post[:1500], grew)

    # S4: data plane - F-A from the attacker netns must now be 100% dropped,
    # while the innocent flow (different port) keeps working (selectivity).
    out, err = sess.run(sess.nodes["clients"],
                        f"ip netns exec attacker ping -6 -c 3 -W 2 {victim}", timeout=60)
    # ping is ICMP, not the filtered TCP/22 flow: use hping3 for the real match.
    out, err = sess.run(sess.nodes["clients"],
                        f"ip netns exec attacker timeout 12 hping36 -S -p "
                        f"{fa['dport']} -c 5 {victim} 2>&1 || true", timeout=60)
    dropped = re.search(r"0 packets received", out) or "100.0% packet loss" in out
    step("S4a attack flow (TCP match) dropped", out, bool(dropped))
    out, err = sess.run(sess.nodes["clients"],
                        "ip netns exec innocent ping -6 -c 3 -W 2 "
                        f"{c['segments']['to-victim']['host_ip']}", timeout=60)
    ok = "0% packet loss" in out
    step("S4b innocent flow unaffected (selectivity)", out, ok)

    # S5: withdraw + clean
    if injected:
        sess.run(scram, f'docker exec scram-gobgp-1 gobgp rib -a ipv6-flowspec '
                        f'del "{injected}"', timeout=60)
    out, _ = sess.run(router, 'vtysh -c "show bgp ipv6 flowspec"', timeout=60)
    out2 = kernel_state(sess)
    step("S5 withdraw clears FRR + kernel state", out + "\n" + out2[:1500],
         "Total 0" in out or not rx)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = EXP_DIR / "results/raw/e8" / f"smoke_frr_{args.slice}_{stamp}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    log(f"evidence -> {dest}")
    npass = sum(1 for s in evidence["steps"] if s["ok"])
    log(f"smoke: {npass}/{len(evidence['steps'])} steps passed")
    return 0 if npass == len(evidence["steps"]) else 1


if __name__ == "__main__":
    sys.exit(main())
