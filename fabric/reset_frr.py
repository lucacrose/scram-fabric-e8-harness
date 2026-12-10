"""P2: E8 reset that asserts a clean state instead of assuming it.

FABRIC twin of `experiment/harness/reset.py` (P7): same order and same
three-views-must-agree contract, with the lab's pe1/GoBGP-docker transport
replaced by vtysh over fablib and gobgp via `docker exec` on scram-vm.

    python reset_frr.py [--slice scram-e8-a] [--reason between-trials]

A failed reset invalidates the trial exactly as in the lab harness.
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
from e8lib import EXP_DIR, E8Session, cfg, local_secrets, log  # noqa: E402

# Same stray-process discipline as the lab reset: a trial is only clean if no
# earlier trial's tcpdump or probe runner is still firing at the victim.
_PROC_LOOP = (
    'for p in /proc/[0-9]*; do [ "$p" = "/proc/$$" ] && continue; '
    "c=$(tr '\\0' ' ' < $p/cmdline 2>/dev/null); "
)
_STRAY_CASE = ('*tcpdump*|*hping3*|*probe.py*|*actor.py*|*"python3 -"*|*ping -6*')


def _stray_scan(sess: E8Session, where: str) -> list[str]:
    """where: 'clients-attacker', 'clients-innocent', 'victim', 'router'."""
    script = _PROC_LOOP + 'case "$c" in ' + _STRAY_CASE + ') echo "${p#/proc/} $c";; esac; done'
    if where.startswith("clients-"):
        ns = where.split("-", 1)[1]
        out, _ = sess.run(sess.nodes["clients"],
                          f"ip netns exec {ns} sh -c {json.dumps(script)}", timeout=60)
    else:
        out, _ = sess.sudo(sess.nodes[where], f"sh -c {json.dumps(script)}", timeout=60)
    return [ln.strip() for ln in (out or "").splitlines() if ln.strip()]


def sweep_strays(sess: E8Session) -> dict:
    # scram included: the trial actor may fall back to running there.
    where = ("clients-attacker", "clients-innocent", "victim", "router", "scram")
    detail, problems = {}, []
    for w in where:
        before = _stray_scan(sess, w)
        after = before
        if before:
            kill = ("for sig in TERM KILL; do " + _PROC_LOOP + 'case "$c" in '
                    + _STRAY_CASE + ") kill -$sig ${p#/proc/} 2>/dev/null;; esac; "
                    "sleep 1; done; true")
            if w.startswith("clients-"):
                sess.run(sess.nodes["clients"],
                         f"ip netns exec {w.split('-',1)[1]} sh -c {json.dumps(kill)}", timeout=120)
            else:
                sess.sudo(sess.nodes[w], f"sh -c {json.dumps(kill)}", timeout=120)
            after = _stray_scan(sess, w)
        detail[w] = {"found": before, "remaining": after}
        if after:
            problems.append(f"{w}: {len(after)} leftover process(es) survived")
    return {"ok": not problems, "detail": detail, "problems": problems}


def django_clear(sess: E8Session) -> list:
    """Delete every active entry through the SCRAM API, from scram-vm itself
    (django publishes 8000 on the VM's localhost). Token never goes to disk."""
    tok = local_secrets().get("scram_api_token") or ""
    if not tok:
        return [{"error": "no scram_api_token in experiment/config/local.yaml"}]
    base = "http://127.0.0.1:8000/api/v1/entries/"
    hdr = f'-H "Authorization: Token {tok}"'
    out, err = sess.run(sess.nodes["scram"],
                        f"curl -sf {hdr} {base}", timeout=60)
    try:
        rows = json.loads(out).get("results", [])
    except (json.JSONDecodeError, AttributeError):
        return [{"error": (out + err)[:300]}]
    deleted = []
    for e in rows:
        if not e.get("expiration"):  # active blocks carry an expiration
            continue
        url = e["url"].replace("http://django:8000", "http://127.0.0.1:8000")
        d, e2 = sess.run(sess.nodes["scram"],
                         f"curl -sf -X DELETE {hdr} {url}", timeout=60)
        deleted.append({"id": e.get("id"), "ok": not e2.strip(), "err": e2.strip()[:120]})
    return deleted


def _gobgp_counts(sess: E8Session) -> dict:
    out = {}
    # gobgp family names: ipv6 (unicast), ipv6-flowspec, ipv4-flowspec.
    for fam in ("ipv6", "ipv6-flowspec", "ipv4-flowspec"):
        o, e = sess.run(sess.nodes["scram"],
                        f"docker exec scram-gobgp-1 gobgp -j rib -a {fam}", timeout=60)
        try:
            out[fam] = len(json.loads(o)) if o.strip() not in ("", "null") else 0
        except json.JSONDecodeError:
            out[fam] = -1  # unparseable -> count as dirty
    return out


def gobgp_sweep(sess: E8Session) -> dict:
    """Withdraw anything still in the global RIB, via gobgp CLI (idempotent)."""
    withdrawn = []
    for fam in ("ipv6", "ipv6-flowspec", "ipv4-flowspec"):
        o, _ = sess.run(sess.nodes["scram"],
                        f"docker exec scram-gobgp-1 gobgp -j rib -a {fam}", timeout=60)
        try:
            paths = json.loads(o) if o.strip() not in ("", "null") else []
        except json.JSONDecodeError:
            paths = []
        for p in paths:
            pfx = p.get("nlri", {}).get("prefix") or json.dumps(p.get("nlri"))
            sess.run(sess.nodes["scram"],
                     f'docker exec scram-gobgp-1 gobgp rib -a {fam} del "{pfx}"', timeout=60)
            withdrawn.append({"family": fam, "nlri": pfx})
    return {"withdrawn": withdrawn}


def _frr_counts(sess: E8Session) -> dict:
    router = sess.nodes["router"]
    o, _ = sess.run(router, 'vtysh -c "show bgp ipv6 unicast summary"', timeout=60)
    m = re.search(r"RIB entries\s+(\d+)", o)
    uc = int(m.group(1)) if m else -1
    o2, _ = sess.run(router, 'vtysh -c "show bgp ipv6 flowspec"', timeout=60)
    fs = 0 if "No Flow" in o2 or not o2.strip() else o2.lower().count("destination")
    o3, _ = sess.sudo(router, "ipset list -n | grep -c . || true; "
                              "iptables-save -t mangle | grep -c '^-A' || true")
    lines = [x for x in o3.splitlines() if x.strip().isdigit()]
    return {"bgp_ipv6_unicast": uc, "bgp_ipv6_flowspec": fs,
            "ipsets": int(lines[0]) if lines else 0,
            "mangle_rules": int(lines[1]) if len(lines) > 1 else 0}


def assert_bgp(sess: E8Session) -> dict:
    nbr = cfg()["segments"]["to-scram"]["scram_ip"]
    o, _ = sess.run(sess.nodes["scram"],
                    "docker exec scram-gobgp-1 gobgp -j neigh", timeout=60)
    # gobgp JSON reports sessionState "ESTABLISHED" (uppercase).
    est = nbr in o and re.search(r"established", o, re.I) is not None
    return {"ok": est, "evidence": o[:400]}


def assert_reachability(sess: E8Session) -> dict:
    c = cfg()
    victim = c["segments"]["to-victim"]["host_ip"]
    bad, per_flow = [], {}
    for name, f in c["flows"].items():
        ns = f["netns"]
        tool = (f"timeout 10 hping36 -S -p {f['dport']} -c 3 {victim}"
                if f.get("proto") == "tcp" else
                f"ping -6 -c 3 -W 2 {victim}")
        out, err = sess.run(sess.nodes["clients"],
                            f"ip netns exec {ns} {tool}", timeout=60)
        got = ("0 packets received" not in out) and ("100.0% packet loss" not in out) \
            and ("0% packet loss" in out or "min/avg/max" in out)
        per_flow[name] = {"ok": got, "evidence": (out or err)[-300:]}
        if not got:
            bad.append(name)
    return {"ok": not bad, "per_flow": per_flow, "bad": bad}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    ap.add_argument("--reason", default="manual")
    args = ap.parse_args(argv)

    sess = E8Session(args.slice)
    steps, problems = [], []

    steps.append({"step": "sweep_strays", **sweep_strays(sess)})
    if not steps[0]["ok"]:
        problems.extend(steps[0]["problems"])

    steps.append({"step": "django_clear", "deleted": django_clear(sess)})
    steps.append({"step": "gobgp_sweep", **gobgp_sweep(sess)})

    counts = _frr_counts(sess)
    g = _gobgp_counts(sess)
    empty = {**{f"gobgp_{k}": v for k, v in g.items()},
             "frr_ipv6_unicast": counts["bgp_ipv6_unicast"],
             "frr_ipv6_flowspec": counts["bgp_ipv6_flowspec"]}
    for k, v in empty.items():
        if v != 0:
            problems.append(f"{k} is {v}, expected 0")
    steps.append({"step": "assert_empty", "counts": empty})

    steps.append({"step": "assert_bgp", **assert_bgp(sess)})
    if not steps[-1]["ok"]:
        problems.append("BGP session not established")

    r = assert_reachability(sess)
    steps.append({"step": "assert_reachability", **r})
    if not r["ok"]:
        problems.append(f"reachability failed for {r['bad']}")

    ok = not problems
    result = {"ok": ok, "reason": args.reason, "utc": datetime.now(timezone.utc).isoformat(),
              "steps": steps, "problems": problems}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = EXP_DIR / "results/raw/e8" / f"reset_{args.slice}_{stamp}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(result, indent=2), encoding="utf-8")
    log(f"reset {'OK' if ok else 'FAILED'} -> {dest}")
    for p in problems:
        log(f"  problem: {p}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
