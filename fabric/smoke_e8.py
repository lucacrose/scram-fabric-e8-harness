"""Phase 2 router smoke (plan gates G2, G4, G5) - router_kind: linux-nft.

Runs against a live slice AFTER setup_all.py + enforce/install_router.sh.
Proves the FlowSpec mechanics in isolation, before SCRAM integration:
gobgpd (iBGP RX) -> e8-enforce agent -> nft/blackhole kernel state -> data
plane. Renamed semantics from smoke_frr.py per ledger R-15 (FRR 8.4.4 zebra
SIGABRTs on PBR install; 9.1/10.0 packaging has no netfilter linkage).

    python smoke_e8.py [--slice scram-e8-a]

Evidence JSON -> SCRAM experiment/results/raw/e8/smoke_e8_<slice>_<stamp>.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import EXP_DIR, E8Session, cfg, log  # noqa: E402

GOBGP = "/usr/local/bin/gobgp"


def kernel_state(sess: E8Session) -> str:
    """Enforcement footprint the agent creates (nft rules + blackholes)."""
    out, _ = sess.sudo(
        sess.nodes["router"],
        "echo '### nft'; nft list table inet e8_fs 2>/dev/null; "
        "echo '### blackholes'; ip -6 route show table all | grep blackhole; "
        "echo '### routes'; ip -6 route show | grep -vE '^(fe80|unreachable)'"
    )
    return out


def section_body(text: str, name: str) -> str:
    parts = text.split(f"### {name}")
    return parts[1].split("###")[0] if len(parts) > 1 else ""


def state_grew(base: str, post: str) -> bool:
    return any(section_body(post, s) != section_body(base, s)
               for s in ("nft", "blackholes", "routes"))


def tcp_probe(sess: E8Session, netns: str, dst: str, port: int, n: int = 4) -> tuple[str, bool]:
    """n TCP connects from a client netns; ok == every connect fails (drop)."""
    py = ("import socket;ok=0\nfor i in range(%d):\n"
          "    try:\n        s=socket.create_connection(('%s',%d),3);"
          "        d=s.recv(64);s.close()\n        if d: ok+=1\n"
          "    except OSError: pass\nprint('successes:', ok)" % (n, dst, port))
    out, err = sess.run(sess.nodes["clients"],
                        f'ip netns exec {netns} python3 -c "{py}"', timeout=90)
    text = (out or err or "").strip()
    return text, f"successes: 0" in text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    args = ap.parse_args(argv)

    c = cfg()
    sess = E8Session(args.slice)
    router, scram, clients = sess.nodes["router"], sess.nodes["scram"], sess.nodes["clients"]
    nbr = c["segments"]["to-scram"]["scram_ip"]
    victim = c["segments"]["to-victim"]["host_ip"]
    fa, fb = c["flows"]["F-A"], c["flows"]["F-B"]
    spec = (f'destination {victim}/128 source {fa["src"]}/128 protocol tcp '
            f'destination-port {fa["dport"]} then rate-limit 0')
    evidence = {"utc": datetime.now(timezone.utc).isoformat(),
                "router_kind": "linux-nft", "steps": []}

    def step(name: str, out: str, ok: bool) -> None:
        evidence["steps"].append({"step": name, "ok": bool(ok),
                                  "evidence": (out or "").strip()[:2000]})
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
        log((out or "").strip()[:400])

    # S0 (implicit): clear any leftovers so this run has a clean baseline
    sess.run(scram, "docker exec scram-gobgp-1 gobgp global rib -a ipv6-flowspec del all; "
                    "docker exec scram-gobgp-1 gobgp global rib -a ipv6 del all", timeout=60)
    time.sleep(2)

    # S1: iBGP session established (router-side gobgpd <-> scram gobgp)
    out = ""
    for _ in range(6):
        out, _ = sess.run(router, f"{GOBGP} neigh", timeout=60)
        if "Establ" in out:
            break
        time.sleep(10)
    step("S1 iBGP Established (router <-> gobgp)", out, "Establ" in out and nbr in out)

    # S2: flowspec AF (safi 133) negotiated both directions, session ESTAB
    out, _ = sess.run(router, f"{GOBGP} -j neighbor {nbr}", timeout=60)
    s2 = False
    try:
        j = json.loads(out)
        st = j["state"]

        def fs_caps(side):
            return any(c.get("Cap", {}).get("MultiProtocol", {}).get("family", {}).get("safi") == 133
                       for c in st.get(side, []))
        s2 = st.get("session_state") == 6 and fs_caps("remote_cap") and fs_caps("local_cap")
    except (json.JSONDecodeError, KeyError, TypeError):
        pass
    step("S2 flowspec AF established (safi 133 both sides)", out[:800], s2)

    base = kernel_state(sess)
    evidence["kernel_baseline"] = base

    # S3a: inject the F-A FlowSpec NLRI (drop semantics) into scram's gobgp
    out, err = sess.run(scram,
                        f"docker exec scram-gobgp-1 gobgp global rib -a ipv6-flowspec "
                        f"add match {spec}", timeout=60)
    step("S3a gobgp injected flowspec NLRI", (out + " " + err).strip() or "(ok)",
         "error" not in (out + err).lower())

    # S3b: router-side gobgp RX-ed it over iBGP
    out, _ = sess.run(router, f"{GOBGP} -j global rib -a ipv6-flowspec", timeout=60)
    rx = victim in out and fa["src"] in out and nbr in out
    step("S3b router gobgp RX-ed the flowspec route", out[:1500], rx)

    # S3c: e8-enforce mirrored it into nft (drop rule with full 5-tuple)
    time.sleep(3)
    out, _ = sess.run(router, "nft list table inet e8_fs", timeout=60)
    mirrored = (fa["src"] in out and victim in out
                and f"tcp dport {fa['dport']}" in out and "drop" in out)
    step("S3c nft drop rule installed by e8-enforce", out, mirrored)

    # S3d: kernel state changed vs baseline (no FRR-era stale state reuse)
    post = kernel_state(sess)
    evidence["kernel_after_inject"] = post
    step("S3d kernel enforcement state appeared", post[:1500], state_grew(base, post))

    # S4a: data plane - F-A from the attacker netns must be 100% dropped.
    # Re-assert first: SCRAM's 30 s perform_process_updates beat reprocesses
    # stale DB entries and re-pushes their withdrawal, which evicts the
    # manually injected NLRI (not in SCRAM's DB) if a tick lands mid-smoke
    # (observed on scram-e8-b 06:02:12 -> nft rule gone 06:02:13).
    out, _ = sess.run(router, "nft list table inet e8_fs", timeout=60)
    if f"tcp dport {fa['dport']}" not in out:
        evidence["S4a_reinject_after_beat"] = out
        sess.run(scram,
                 f"docker exec scram-gobgp-1 gobgp global rib -a ipv6-flowspec "
                 f"add match {spec}", timeout=60)
        time.sleep(2)
    out, dropped = tcp_probe(sess, fa["netns"], fa["dst"], fa["dport"])
    step("S4a attack flow (TCP match) dropped", out, dropped)

    # S4b: selectivity - the OTHER flow to the same victim keeps working
    req = repr(fb["request"].encode())  # b'GET / HTTP/1.0\r\n\r\n' as source literal
    py = ("import socket;"
          f"s=socket.create_connection(('{fb['dst']}',{fb['dport']}),5);"
          f"s.sendall({req});d=b''\n"
          "while True:\n    c=s.recv(64)\n    if not c: break\n    d+=c\n"
          "s.close();print(d.decode(errors='replace'))")
    out, err = sess.run(clients, f"ip netns exec {fb['netns']} python3 -c \"{py}\"",
                        timeout=90)
    ok = fb["expect"] in (out + err)
    if not ok:  # also confirm a NON-matching port on the attack triple survives
        out2, dropped2 = tcp_probe(sess, fa["netns"], fa["dst"], fb["dport"])
        ok = not dropped2 and fb["expect"] in out  # port-80 from attacker must pass
    step("S4b innocent flow unaffected (selectivity)", out, ok)

    # S5: withdraw clears the agent's kernel state, traffic recovers
    out, _ = sess.run(scram,
                      f"docker exec scram-gobgp-1 gobgp global rib -a ipv6-flowspec "
                      f"del match {spec}", timeout=60)
    time.sleep(3)
    post2 = kernel_state(sess)
    out3, _ = tcp_probe(sess, fa["netns"], fa["dst"], fa["dport"])
    cleared = "drop" not in post2 and "successes: 4" in out3
    step("S5 withdraw clears nft + traffic recovers",
         post2[:1200] + "\n" + out3, cleared)

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = EXP_DIR / "results/raw/e8" / f"smoke_e8_{args.slice}_{stamp}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    log(f"evidence -> {dest}")
    npass = sum(1 for s in evidence["steps"] if s["ok"])
    log(f"smoke: {npass}/{len(evidence['steps'])} steps passed")
    return 0 if npass == len(evidence["steps"]) else 1


if __name__ == "__main__":
    sys.exit(main())
