"""Gate P3 (plan §Gate P3): cold-start + timing-plane gates.

Items (evidence JSON next to the other gate artifacts):
  restartx3  mini inject->enforce->withdraw cycle after each of 3 consecutive
             SCRAM-service + router-service restarts (G1-F..G5-F, G9-F re-check)
  G6-F       chrony offset spread (< max_offset_ms) + baseline RTTs
             scram<->router (to-scram) and clients<->victim (data plane)
  G7-F       30 s at 100 pps: >= 99.9% delivery, p95 send-interval jitter < 2 ms
  G8-F       victim capture SYN count matches probe count within 1%;
             0 packets dropped by the capture kernel
"""
from __future__ import annotations

import json
import re
import shlex
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from e8lib import EXP_DIR, E8Session, cfg, local_secrets, log
import reset_frr
from run_e8_trial import PROBE_SRC, chrony, worst_pair_ms
from run_gate_p2 import burst, nft_packets, rib_counts

CHECKS: list[tuple[str, bool]] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    CHECKS.append((name, ok))
    log(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" :: {detail[:120]}" if detail else ""))


def api(sess: E8Session, *args: str) -> str:
    """curl the SCRAM API from scram-vm (loopback); returns response body."""
    o, e = sess.run(sess.nodes["scram"],
                    "curl -s -H 'Authorization: Token " + local_secrets()["scram_api_token"]
                    + "' " + " ".join(args) + " http://127.0.0.1:8000/api/v1/entries/ ; true",
                    timeout=60)
    return (o or e or "").strip()


def wait_api_up(sess: E8Session, timeout: int = 150) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        o, _ = sess.run(sess.nodes["scram"],
                        "curl -s -o /dev/null -w '%{http_code}' -m 5 "
                        "http://127.0.0.1:8000/api/v1/entries/ ; true", timeout=30)
        if (o or "").strip() in ("200", "401", "403"):
            return True
        time.sleep(5)
    return False


def wait_bgp_established(sess: E8Session, timeout: int = 150) -> bool:
    nbr = cfg()["segments"]["to-scram"]["scram_ip"]
    t0 = time.time()
    while time.time() - t0 < timeout:
        o, _ = sess.run(sess.nodes["router"], "/usr/local/bin/gobgp -j neighbor", timeout=30)
        try:
            for p in json.loads(o):
                if (p.get("conf") or {}).get("neighbor_address") == nbr \
                        and (p.get("state") or {}).get("session_state") == 6:
                    return True
        except (json.JSONDecodeError, TypeError):
            pass
        time.sleep(5)
    return False


def poll_nft(sess: E8Session, want_present: bool, timeout: int = 40) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        o, _ = sess.sudo(sess.nodes["router"],
                         "nft list table inet e8_fs 2>/dev/null | grep -c 'counter packets' || true",
                         timeout=30)
        n = int((o or "0").strip() or 0)
        if (n >= 1) == want_present:
            return True
        time.sleep(1)
    return False


def mini_cycle(sess: E8Session) -> dict:
    """flowspec POST -> nft mirror -> selectivity -> DELETE -> clean; all via API."""
    c = cfg()
    cond = c["conditions"]["flowspec"]
    exp = (datetime.now(timezone.utc) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = {"actiontype": cond["actiontype"], "comment": cond["comment"],
               "expiration": exp, "flowspec_route": cond["flowspec_route"]}
    body = api(sess, "-X POST -H 'Content-Type: application/json' -d "
               + shlex.quote(json.dumps(payload)))
    m = re.search(r"/entries/(\d+)/", body)
    rid = m.group(1) if m else None
    res = {"post_ok": rid is not None, "entry": rid}
    if rid:
        res["nft_appeared"] = poll_nft(sess, True)
        res["fa_dropped"] = burst(sess, c["flows"]["F-A"])["ok"] == 0
        res["fb_passes"] = burst(sess, c["flows"]["F-B"])["ok"] == 3
        sess.run(sess.nodes["scram"],
                 f"curl -s -o /dev/null -X DELETE -H 'Authorization: Token "
                 f"{local_secrets()['scram_api_token']}' "
                 f"http://127.0.0.1:8000/api/v1/entries/{rid}/ ; true", timeout=30)
        res["nft_gone"] = poll_nft(sess, False)
        res["fa_restored"] = burst(sess, c["flows"]["F-A"])["ok"] == 3
    return res


def rtt(sess: E8Session, node: str, dst: str, netns: str = "", inner: str = "",
        n: int = 20) -> dict:
    """ICMP RTT from the place that actually owns a data-plane source address:
    host main netns (router), a named netns (clients attacker), or a container's
    netns via nsenter (scram's gobgp container owns 2001:db8:ff::2)."""
    if inner:
        pid, _ = sess.run(sess.nodes[node], f"docker inspect -f '{{{{.State.Pid}}}}' {inner}",
                          timeout=30)
        pre = f"nsenter -n -t {pid.strip()} "
    elif netns:
        pre = f"ip netns exec {netns} "
    else:
        pre = ""
    o, e = sess.sudo(sess.nodes[node],
                     f"{pre}ping -6 -c {n} -i 0.2 {shlex.quote(dst)} 2>&1 | tail -3",
                     timeout=90)
    text = (o or e or "")
    m = re.search(r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text)
    rx = re.search(r"(\d+) received", text)
    return {"sent": n, "recv": int(rx.group(1)) if rx else 0,
            "min_avg_max_ms": [float(x) for x in m.groups()[:3]] if m else None,
            "evidence": text[:200]}


G8_COUNT_SRC = r"""#!/usr/bin/env bash
# Count SYNs seen in the gate P3 capture. Kept as an uploaded file because the
# filter's [ ] & characters die in nested ssh quoting. Note: inside bash DOUBLE
# quotes "\&" stays a literal backslash-amp and makes an invalid BPF filter
# (that produced syns=0 on 2026-12-11), so the tcpdump filter is single-quoted
# with variables spliced in.
set -u
pcap="$1" port="$2" dst="$3"
total=$(tcpdump -r "$pcap" -nn 2>/dev/null | grep -c "\[S\]")
syns=$(tcpdump -r "$pcap" -nn 'tcp[tcpflags] & tcp-syn != 0' 2>/dev/null | grep -cE "dport $port")
captured=$(grep -oE '[0-9]+ packets captured' "$4" | head -1 | grep -oE '[0-9]+')
echo "total_S_flag_lines=$total syn_filter_lines=$syns captured=$captured"
"""


def g7_g8(sess: E8Session, out_dir: Path) -> dict:
    """30 s probe-grid run with a dedicated victim capture; returns measurements."""
    c = cfg()
    remote = "/opt/e8/raw/gatep3"
    sess.sudo(sess.nodes["clients"], f"mkdir -p {remote} && chmod 777 {remote}")
    sess.sudo(sess.nodes["victim"], f"mkdir -p {remote} && chmod 777 {remote}")
    sess.upload_text(sess.nodes["clients"], PROBE_SRC, f"{remote}/probe.py")
    fa = c["flows"]["F-A"]
    dur = 30
    hz = 1000.0 / c["probe"]["interval_ms"]

    # dedicated capture so tcpdump's own drop stats survive (stderr -> file);
    # stdout MUST go to /dev/null or the backgrounded tcpdump keeps the exec
    # channel open and the ssh call blocks forever.
    sess.sudo(sess.nodes["victim"],
              f"ip netns exec victim nohup tcpdump -i any -nn -w {remote}/g8.pcap "
              f"'tcp and (dst net 2001:db8:100::100 or src net 2001:db8:100::100)' "
              f">/dev/null 2>{remote}/g8.err &", timeout=30)
    sess.sudo(sess.nodes["clients"],
              f"ip netns exec {fa['netns']} nohup python3 {remote}/probe.py "
              f"{fa['dst']} {fa['dport']} {hz} {dur} {remote}/g7.jsonl "
              f">/dev/null 2>&1 &", timeout=30)
    time.sleep(dur + 4)
    sess.sudo(sess.nodes["victim"], "pkill -f 'tcpdump -i any' || true")
    time.sleep(2)
    sess.download(sess.nodes["clients"], f"{remote}/g7.jsonl", out_dir / "g7.jsonl")
    sess.download(sess.nodes["victim"], f"{remote}/g8.err", out_dir / "g8.err")

    rows = [json.loads(l) for l in
            (out_dir / "g7.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    used = [r for r in rows if not r.get("dropped")]
    delivery = sum(1 for r in used if r["ok"]) / max(1, len(used))
    iv = 1e9 / hz
    jit = sorted(abs((b["sent_ns"] - a["sent_ns"]) - iv)
                 for a, b in zip(used, used[1:]))
    p95 = jit[int(0.95 * len(jit))] / 1e6 if jit else None

    sess.upload_text(sess.nodes["victim"], G8_COUNT_SRC, "/tmp/g8count.sh")
    out, _ = sess.sudo(sess.nodes["victim"],
                       f"sed -i 's/\\r$//' /tmp/g8count.sh; bash /tmp/g8count.sh "
                       f"{remote}/g8.pcap {fa['dport']} {fa['dst']} {remote}/g8.err",
                       timeout=120)
    counts = {}
    for tok in (out or "").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            if v.isdigit():
                counts[k] = int(v)
    # primary: pure-[S] text lines (the capture filter already restricts to
    # victim traffic; SYN-ACK replies render as [S.] and do not match);
    # the BPF-filter count is the cross-check.
    syn_n = counts.get("total_S_flag_lines", -1)
    if syn_n < 0:
        syn_n = counts.get("syn_filter_lines", 0)
    g8err = (out_dir / "g8.err").read_text(encoding="utf-8")
    m = re.search(r"(\d+) packets? dropped by kernel", g8err)
    dropped_by_kernel = int(m.group(1)) if m else -1

    sess.sudo(sess.nodes["victim"], f"rm -rf {remote} || true")
    sess.sudo(sess.nodes["clients"], f"rm -rf {remote} || true")
    return {"seconds": dur, "sent": len(rows), "usable": len(used),
            "delivery": round(delivery, 5), "p95_jitter_ms": round(p95, 3) if p95 is not None else None,
            "syn_in_capture": syn_n, "capture_counts": counts,
            "capture_vs_probes_ratio": round(syn_n / max(1, len(rows)), 4),
            "dropped_by_kernel": dropped_by_kernel, "capture_err": g8err[:300]}


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    args = ap.parse_args(argv)
    c = cfg()
    sess = E8Session(args.slice)
    out_dir = EXP_DIR / "results/raw/e8"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evid: dict = {"slice": args.slice, "generated": stamp, "router_kind": c["router_kind"]}
    out_path = out_dir / f"gate_p3_{args.slice}_{stamp}.json"

    def emit() -> None:  # incremental: a hung phase must not lose earlier evidence
        evid["checks"] = [{"name": n, "ok": ok} for n, ok in CHECKS]
        out_path.write_text(json.dumps(evid, indent=2), encoding="utf-8")

    # ---- G6-F: clocks + RTT -----------------------------------------------
    offs = chrony(sess, "g6", out_dir)
    spread = worst_pair_ms(offs)
    evid["g6_clock_offsets_s"] = offs
    evid["g6_worst_pair_spread_ms"] = round(spread, 4)
    check("G6-F chrony offset spread < budget", spread < c["clock"]["max_offset_ms"],
          f"spread={spread:.3f}ms budget={c['clock']['max_offset_ms']}ms")
    seg = c["segments"]["to-scram"]
    rtt_sr = rtt(sess, "scram", seg["router_ip"], inner="scram-gobgp-1")
    rtt_rs = rtt(sess, "router", seg["scram_ip"])
    rtt_cv = rtt(sess, "clients", c["flows"]["F-A"]["dst"], netns="attacker")
    evid["g6_rtt_ms"] = {"scram_gobgp_to_router": rtt_sr, "router_to_scram_gobgp": rtt_rs,
                         "clients_attacker_to_victim": rtt_cv}
    check("G6-F baseline RTTs recorded", all(r["recv"] >= 15 for r in (rtt_sr, rtt_rs, rtt_cv)),
          json.dumps({k: {"recv": v["recv"], "rtt": v["min_avg_max_ms"]}
                      for k, v in evid["g6_rtt_ms"].items()}))
    emit()

    # ---- G7-F / G8-F: probe grid + capture completeness --------------------
    m = g7_g8(sess, out_dir)
    evid["g7_g8"] = m
    check("G7-F delivery >= 99.9%", m["delivery"] >= 0.999,
          f"delivery={m['delivery']} of {m['usable']}")
    check("G7-F p95 send-interval jitter < 2 ms", m["p95_jitter_ms"] is not None
          and m["p95_jitter_ms"] < 2.0, f"p95={m['p95_jitter_ms']}ms")
    check("G8-F capture SYN count within 1% of probes sent",
          abs(m["capture_vs_probes_ratio"] - 1.0) <= 0.01,
          f"syns={m['syn_in_capture']} probes={m['sent']} ratio={m['capture_vs_probes_ratio']}")
    check("G8-F 0 packets dropped by capture kernel", m["dropped_by_kernel"] == 0,
          f"dropped={m['dropped_by_kernel']}")
    emit()

    # ---- restart x3 with full mini-cycle after each -----------------------
    cycles = []
    for cyc in (1, 2, 3):
        log(f"restart cycle {cyc}: router e8-gobgp+e8-enforce, SCRAM services ...")
        sess.sudo(sess.nodes["router"], "systemctl restart e8-gobgp e8-enforce")
        sess.run(sess.nodes["scram"],
                 "docker restart scram-gobgp-1 scram-translator-1 scram-celery-worker-1 "
                 "scram-celery-beat-1 scram-django-1", timeout=180)
        up = wait_api_up(sess)
        bgp = wait_bgp_established(sess)
        time.sleep(5)
        res = mini_cycle(sess) if up and bgp else {"post_ok": False}
        res.update({"cycle": cyc, "api_up": up, "bgp_established": bgp})
        cycles.append(res)
        ok = all(res.get(k) for k in ("api_up", "bgp_established", "post_ok",
                                      "nft_appeared", "fa_dropped", "fb_passes",
                                      "nft_gone", "fa_restored"))
        check(f"restart cycle {cyc}: BGP+API recover, enforce+withdraw mini-cycle", ok,
              json.dumps(res)[:150])
        emit()
    evid["restart_cycles"] = cycles

    # clean slate after the cycles
    rst = reset_frr.main(["--slice", args.slice, "--reason", "post-gate-p3"])
    check("reset_frr clean after gate P3", rst == 0)

    emit()
    npass = sum(1 for _, ok in CHECKS if ok)
    log(f"evidence -> {out_path}")
    log(f"gate P3: {npass}/{len(CHECKS)} checks passed")
    return 0 if npass == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
