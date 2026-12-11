"""Gate P2 (plan section 4): router engine parity, driven end-to-end via the
SCRAM API -- not raw gobgp CLI (that is smoke_e8.py's job). router_kind:
linux-nft (ledger R-15): router view is router gobgpd RIB + e8-enforce kernel
state (nft inet e8_fs, blackhole routes).

    python run_gate_p2.py [--slice scram-e8-a]

Checklist (plan): G2-F iBGP both AFs Established; G4-F RTBH POST drops all 3
flows and DELETE restores 100%; G5-F FlowSpec R5 POST drops F-A only, nft
counters increment, DELETE leaves 0 routes and 0 nft rules; reset_frr.py
asserts empty Django entries / gobgp RIBs / kernel state before and after.

Evidence JSON -> SCRAM experiment/results/raw/e8/gate_p2_<slice>_<stamp>.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import EXP_DIR, E8Session, cfg, local_secrets, log  # noqa: E402
import reset_frr  # noqa: E402

GOBGP = "/usr/local/bin/gobgp"

# One API request per invocation; the token only ever travels on stdin.
API_SRC = r'''
import json, sys, urllib.request, urllib.error
d = json.loads(sys.stdin.readline())
data = json.dumps(d["body"]).encode() if d.get("body") is not None else None
req = urllib.request.Request(d["base"] + d["path"], data=data, method=d["method"],
    headers={"Authorization": "Token " + d["token"], "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        raw, status = r.read(), r.status
except urllib.error.HTTPError as e:
    raw, status = e.read(), e.code
except OSError as e:
    print(json.dumps({"status": 0, "body": {"_transport": "%s: %s" % (type(e).__name__, e)}}))
    raise SystemExit
try:
    body = json.loads(raw or b"null")
except json.JSONDecodeError:
    body = {"_text": (raw or b"").decode("utf-8", "replace")[:300]}
print(json.dumps({"status": status, "body": body}))
'''


class Api:
    """SCRAM entry API from clients-vm via the v6 front; scram-vm localhost
    as fallback (same choice the trial driver makes)."""

    def __init__(self, sess: E8Session):
        self.sess = sess
        tok = local_secrets().get("scram_api_token") or ""
        if not tok:
            raise RuntimeError("no scram_api_token in experiment/config/local.yaml")
        self.tok = tok
        base = f"http://[{sess.nodes['scram'].get_management_ip()}]:8100"
        code, _ = sess.run(sess.nodes["clients"],
                           f"curl -s -m 5 -o /dev/null -w '%{{http_code}}' {base}/api/v1/entries/",
                           timeout=30)
        if (code or "").strip() in ("200", "401", "403"):
            self.node, self.base = sess.nodes["clients"], base
        else:
            self.node, self.base = sess.nodes["scram"], "http://127.0.0.1:8000"
        sess.upload_text(self.node, API_SRC, "/tmp/e8_api.py")
        log(f"api front: {self.base} (from {'clients' if self.node is sess.nodes['clients'] else 'scram'})")

    def call(self, method: str, path: str, body: dict | None = None) -> dict:
        cfgd = {"base": self.base, "token": self.tok, "method": method,
                "path": path, "body": body}
        out, err = self.sess.run(self.node, "python3 /tmp/e8_api.py",
                                 input=json.dumps(cfgd), timeout=90)
        try:
            return json.loads((out or "").strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return {"status": 0, "body": {"_raw": (out + err)[:300]}}

    @staticmethod
    def delete_path(resp_body: dict, base: str) -> str:
        url = (resp_body or {}).get("url") or ""
        for prefix in ("http://django:8000", "http://127.0.0.1:8000", base):
            if url.startswith(prefix):
                url = url[len(prefix):]
        return url if url.startswith("/") else ""


def burst(sess: E8Session, flow: dict, n: int = 3, timeout: int = 2) -> dict:
    """n full probes (connect; plus request/expect for HTTP flows) from the
    flow's netns. Returns {"ok": k, "evidence": ...}."""
    dst, port = flow["dst"], flow["dport"]
    if flow.get("request"):
        req = repr(flow["request"].encode())
        exp = flow["expect"]
        py = (f"import socket;ok=0\nfor i in range({n}):\n"
              f"    try:\n        s=socket.create_connection(('{dst}',{port}),{timeout});"
              f"        s.sendall({req});d=b''\n"
              "        while True:\n            c=s.recv(64)\n            if not c: break\n            d+=c\n"
              f"        s.close()\n        if {exp!r} in d.decode(errors='replace'): ok+=1\n"
              "    except OSError: pass\nprint('successes:', ok)")
    else:
        py = (f"import socket;ok=0\nfor i in range({n}):\n"
              f"    try:\n        s=socket.create_connection(('{dst}',{port}),{timeout});"
              "        d=s.recv(64);s.close()\n        if d: ok+=1\n"
              "    except OSError: pass\nprint('successes:', ok)")
    out, err = sess.run(sess.nodes["clients"],
                        f'ip netns exec {flow["netns"]} python3 -c "{py}"', timeout=120)
    text = (out or err or "").strip()
    k = int(text.rsplit(":", 1)[-1]) if "successes:" in text else -1
    return {"ok": k, "n": n, "evidence": text}


def nft_packets(sess: E8Session) -> tuple[int, str]:
    out, _ = sess.sudo(sess.nodes["router"], "nft list table inet e8_fs 2>/dev/null", timeout=60)
    total = 0
    for line in out.splitlines():
        toks = line.split()
        if "counter" in toks:  # "... counter packets 12 bytes 744 drop"
            i = toks.index("counter")
            if len(toks) > i + 2 and toks[i + 2].isdigit():
                total += int(toks[i + 2])
    return total, out


def blackholes(sess: E8Session) -> str:
    out, _ = sess.sudo(sess.nodes["router"], "ip -6 route show table all | grep blackhole || true",
                       timeout=60)
    return (out or "").strip()


def rib_counts(sess: E8Session) -> dict:
    out = {}
    for side, cmd in ((f"router", f"{GOBGP} -j global rib -a {{fam}}"),
                      ("scram", f"docker exec scram-gobgp-1 gobgp -j global rib -a {{fam}}")):
        for fam in ("ipv6", "ipv6-flowspec"):
            o, _ = sess.run(sess.nodes[side], cmd.format(fam=fam), timeout=60)
            try:
                parsed = json.loads(o) if o.strip() not in ("", "null") else None
                out[f"{side}:{fam}"] = len(parsed) if parsed else 0
            except (json.JSONDecodeError, TypeError):
                out[f"{side}:{fam}"] = -1
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    args = ap.parse_args(argv)

    c = cfg()
    sess = E8Session(args.slice)
    router, scram = sess.nodes["router"], sess.nodes["scram"]
    nbr = c["segments"]["to-scram"]["scram_ip"]
    flows = c["flows"]
    evidence = {"utc": datetime.now(timezone.utc).isoformat(),
                "router_kind": "linux-nft", "slice": args.slice, "checks": []}

    def check(item: str, ok: bool, ev: str) -> None:
        evidence["checks"].append({"item": item, "ok": bool(ok), "evidence": str(ev)[:2000]})
        print(f"[{'PASS' if ok else 'FAIL'}] {item}")
        log(str(ev).strip()[:400])

    # --- pre: reset asserts the clean baseline (plan item: reset verified) ---
    rst = reset_frr.main(["--slice", args.slice, "--reason", "gate-p2-pre"])
    check("reset_frr asserts clean baseline", rst == 0, f"reset rc={rst}")
    if rst != 0:
        _emit(evidence, args.slice)
        return 1

    # --- G2-F: iBGP established, unicast + flowspec AFs ---
    out = ""
    for _ in range(6):
        out, _ = sess.run(router, f"{GOBGP} neigh", timeout=60)
        if "Establ" in out:
            break
        time.sleep(10)
    check("G2-F iBGP Established (unicast plane)", "Establ" in out and nbr in out, out)

    out, _ = sess.run(router, f"{GOBGP} -j neighbor {nbr}", timeout=60)
    af_ok = False
    try:
        st = json.loads(out)["state"]

        def fs_caps(side):
            return any(x.get("Cap", {}).get("MultiProtocol", {}).get("family", {}).get("safi") == 133
                       for x in st.get(side, []))
        af_ok = st.get("session_state") == 6 and fs_caps("remote_cap") and fs_caps("local_cap")
    except (json.JSONDecodeError, KeyError, TypeError):
        pass
    check("G2-F flowspec AF (safi 133) both directions", af_ok, out[:800])

    api = Api(sess)
    exp = (datetime.now(timezone.utc) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")

    # --- G4-F: RTBH via the SCRAM API drops ALL flows, DELETE restores ---
    payload = {**{k: v for k, v in c["conditions"]["rtbh"].items()}, "expiration": exp}
    r = api.call("POST", "/api/v1/entries/", payload)
    check("G4-F RTBH POST accepted", 200 <= r.get("status", 0) < 300, r)
    del_path = Api.delete_path(r.get("body") or {}, api.base)
    time.sleep(5)  # SCRAM -> gobgp -> iBGP -> agent (0.5 s poll) -> kernel
    bh = blackholes(sess)
    victim_pfx = c["conditions"]["rtbh"]["route"].rsplit("/", 1)[0]
    check("G4-F blackhole route installed", f"blackhole {victim_pfx}" in bh, bh)
    bursts = {name: burst(sess, f) for name, f in flows.items()}
    check("G4-F all 3 flows dropped under RTBH",
          all(b["ok"] == 0 for b in bursts.values()), bursts)
    r = api.call("DELETE", del_path) if del_path else {"status": 0, "body": "no url"}
    check("G4-F RTBH DELETE accepted", 200 <= r.get("status", 0) < 300, r)
    time.sleep(5)
    bh = blackholes(sess)
    extra = [ln for ln in bh.splitlines()
             if ln.strip() and not ln.startswith(f"blackhole {c['bgp']['rtbh_next_hop']} ")]
    check("G4-F blackhole removed after DELETE", victim_pfx not in bh and not extra, bh)
    bursts = {name: burst(sess, f) for name, f in flows.items()}
    check("G4-F all 3 flows restored", all(b["ok"] == b["n"] for b in bursts.values()), bursts)

    # --- G5-F: FlowSpec R5 via the SCRAM API drops F-A only ---
    payload = {**{k: v for k, v in c["conditions"]["flowspec"].items()}, "expiration": exp}
    r = api.call("POST", "/api/v1/entries/", payload)
    check("G5-F FlowSpec POST accepted", 200 <= r.get("status", 0) < 300, r)
    del_path = Api.delete_path(r.get("body") or {}, api.base)
    time.sleep(5)
    out, _ = sess.run(router, "nft list table inet e8_fs 2>/dev/null", timeout=60)
    fa = flows["F-A"]
    mirrored = (fa["src"] in out and fa["dst"] in out
                and f"tcp dport {fa['dport']}" in out and "drop" in out)
    check("G5-F nft drop rule mirrors the FlowSpec", mirrored, out)
    bursts = {name: burst(sess, f) for name, f in flows.items()}
    check("G5-F F-A dropped, F-B and F-C pass (selectivity)",
          bursts["F-A"]["ok"] == 0 and bursts["F-B"]["ok"] == bursts["F-B"]["n"]
          and bursts["F-C"]["ok"] == bursts["F-C"]["n"], bursts)
    pkts, _ = nft_packets(sess)
    check("G5-F nft counter incremented by dropped traffic", pkts > 0, f"packets={pkts}")
    r = api.call("DELETE", del_path) if del_path else {"status": 0, "body": "no url"}
    check("G5-F FlowSpec DELETE accepted", 200 <= r.get("status", 0) < 300, r)
    time.sleep(5)
    ribs = rib_counts(sess)
    check("G5-F FlowSpec RIBs empty on both sides",
          ribs.get("router:ipv6-flowspec") == 0 and ribs.get("scram:ipv6-flowspec") == 0, ribs)
    # nft renders counted rules as '... counter packets N bytes M drop', so a
    # 'counter drop' grep would match nothing; count 'counter packets' instead.
    out, _ = sess.sudo(router, "nft list table inet e8_fs 2>/dev/null | grep -c 'counter packets' || true",
                       timeout=60)
    check("G5-F 0 nft drop rules after DELETE", (out or "").strip() == "0", out)
    b = burst(sess, fa)
    check("G5-F F-A restored", b["ok"] == b["n"], b)

    # --- post: the same reset passes on the now-dirty system (verified) ---
    rst = reset_frr.main(["--slice", args.slice, "--reason", "gate-p2-post"])
    check("reset_frr restores clean state", rst == 0, f"reset rc={rst}")

    _emit(evidence, args.slice)
    npass = sum(1 for s in evidence["checks"] if s["ok"])
    log(f"gate P2: {npass}/{len(evidence['checks'])} checks passed")
    return 0 if npass == len(evidence["checks"]) else 1


def _emit(evidence: dict, slice_name: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = EXP_DIR / "results/raw/e8" / f"gate_p2_{slice_name}_{stamp}.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(evidence, indent=2, default=str), encoding="utf-8")
    log(f"evidence -> {dest}")


if __name__ == "__main__":
    sys.exit(main())
