"""E8 trial driver (plan P4): one 60 s trial of one condition on a live slice.

Clock protocol (prereg-e8-frr.md): probe runners AND the API actor run on
clients-vm, so t0, the probe log and the drop detection share one clock. The
workstation only orchestrates, snapshots the router side, and collects. If the
SCRAM API is not reachable from clients-vm's management NIC (unproven ingress
rule), the actor falls back to scram-vm and the manifest records
`actor_host: scram` so the analysis knows M3 crosses a chrony boundary.

    python run_e8_trial.py --condition rtbh --index 0 --purpose pilot [--window 60]

Artifacts -> SCRAM experiment/results/raw/e8/<trial_id>/:
  manifest.json  probe_{F-A,F-B,F-C}.jsonl  actor.jsonl  verdict.json
  pcap/{victim,attacker,innocent,bgp}.pcap  router_snapshots/*.txt  chrony_*.txt
The API token never lands in a downloaded file: it is piped to the actor's
stdin and exists only in that process.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import shlex
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import EXP_DIR, E8Session, cfg, local_secrets, log, utc  # noqa: E402
import reset_frr  # noqa: E402

# ---------------- on-VM programs (uploaded to the actor/probe hosts) ----------

PROBE_SRC = r'''
import json, socket, sys, time
# args: dst dport rate_hz duration_s out_path [request expect]
dst, dport, hz, dur, out = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), \
    float(sys.argv[4]), sys.argv[5]
req = sys.argv[6].encode().decode("unicode_escape").encode() if len(sys.argv) > 6 else None
expect = sys.argv[7] if len(sys.argv) > 7 else None
period = 1.0 / hz
start = time.time()
end = start + dur
with open(out, "w") as f:
    nxt = start
    while time.time() < end:
        nxt += period
        if time.time() > nxt + 0.15:      # drift >150 ms: lose the slot (E3 rule)
            rec = {"slot_ns": int(nxt * 1e9), "dropped": True}
        else:
            ok, err = False, None
            s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            s.settimeout(0.5)
            t0 = time.time_ns()
            try:
                s.connect((dst, dport))
                if req is None:           # F-A: connect success is the verdict
                    ok = True
                else:                     # F-B/F-C: full request, expect substring
                    s.sendall(req)
                    buf = b""
                    while len(buf) < 4096:
                        chunk = s.recv(1024)
                        if not chunk:
                            break
                        buf += chunk
                        if expect and expect.encode() in buf:
                            break
                    ok = bool(expect) and expect.encode() in buf
            except OSError as exc:
                err = type(exc).__name__
            finally:
                s.close()
            rec = {"slot_ns": int(nxt * 1e9), "sent_ns": t0, "done_ns": time.time_ns(),
                   "ok": ok, "err": err}
        f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        f.flush()
        d = nxt - time.time()
        if d > 0:
            time.sleep(d)
'''

ACTOR_SRC = r'''
import json, sys, time, urllib.request, urllib.error
cfgd = json.loads(sys.stdin.readline())
BASE, TOKEN = cfgd["base"], cfgd["token"]
def emit(r):
    sys.stdout.write(json.dumps(r, separators=(",", ":")) + "\n"); sys.stdout.flush()
def request(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
        headers={"Authorization": "Token " + TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw, status = r.read(), r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read(), e.code
    except OSError as e:
        return 0, {"_transport_error": "%s: %s" % (type(e).__name__, e)}
    try:
        return status, json.loads(raw or b"null")
    except json.JSONDecodeError:
        return status, {"_text": raw.decode("utf-8", "replace")[:300]}
start = time.time()
delete_path = None
for a in cfgd["actions"]:
    while True:
        left = a["delay_s"] - (time.time() - start)
        if left <= 0:
            break
        time.sleep(min(left, 0.05))
    t_sent = time.time_ns()
    if a["op"] == "post":
        status, body = request("POST", "/api/v1/entries/", a["payload"])
        ev = {"event": "post", "t_sent_ns": t_sent, "t_done_ns": time.time_ns(),
              "status": status}
        if isinstance(body, dict):
            ev["url"] = body.get("url"); ev["expiration"] = body.get("expiration")
            ev["is_active"] = body.get("is_active")
            url = body.get("url") or ""
            # The API returns an absolute url; strip to a path for the DELETE.
            for prefix in ("http://django:8000", "http://127.0.0.1:8000", BASE):
                if url.startswith(prefix):
                    url = url[len(prefix):]
            if url.startswith("/"):
                delete_path = url
        if status >= 400 or status == 0:
            ev["response"] = body
    else:
        path = delete_path
        status, body = request("DELETE", path) if path else (0, {"_error": "no post url"})
        ev = {"event": "delete", "t_sent_ns": t_sent, "t_done_ns": time.time_ns(),
              "status": status, "path": path}
        if status >= 400 or status == 0:
            ev["response"] = body
    emit(ev)
emit({"event": "end", "t_ns": time.time_ns()})
'''


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def chrony(sess: E8Session, tag: str, out_dir: Path) -> dict[str, float]:
    """Raw chronyc tracking per VM + parsed signed offset (seconds, + = slow).

    A VM reading NTP as t reports local clock t - offset, so a timestamp x on
    VM A corresponds to x + (offA - offB) on VM B's clock."""
    offs = {}
    for role, node in sess.nodes.items():
        o, _ = sess.run(node, "chronyc tracking 2>/dev/null | head -8", timeout=30)
        (out_dir / f"chrony_{role}_{tag}.txt").write_text(o, encoding="utf-8")
        m = re.search(r"System time\s*:\s*([\d.]+) seconds (slow|fast)", o)
        if m:
            offs[role] = float(m.group(1)) * (1 if m.group(2) == "slow" else -1)
    return offs


def worst_pair_ms(offs: dict[str, float]) -> float:
    ks = list(offs)
    return max((abs(offs[a] - offs[b]) for a in ks for b in ks), default=0.0) * 1000.0


def router_snapshot(sess: E8Session, tag: str, out_dir: Path) -> None:
    # linux-nft router_kind (ledger R-15): gobgpd RIBs + agent kernel state.
    cmds = [
        "/usr/local/bin/gobgp neighbor",
        "/usr/local/bin/gobgp global rib -a ipv6",
        "/usr/local/bin/gobgp global rib -a ipv6-flowspec",
        "nft list table inet e8_fs 2>/dev/null || true",
        "nft list ruleset | grep -c 'counter packets' || true",
        "ip -6 route show table all | grep blackhole || true",
        "ip -6 route show | grep -v fe80 || true",
    ]
    parts = []
    for c in cmds:
        # nft and iproute2 need root; fablib's plain exec is the unprivileged
        # node user, so route every snapshot command through sudo.
        o, e = sess.sudo(sess.nodes["router"], c, timeout=60)
        parts.append(f"### {c}\n{o}{e}")
    (out_dir / "router_snapshots" / f"{tag}.txt").write_text(
        f"# taken at workstation {utc()}\n" + "\n".join(parts), encoding="utf-8")


def start_capture(sess: E8Session, tid: str, remote_dir: str) -> None:
    c = cfg()["capture"]
    ts = f"--time-stamp-precision={c['precision']} -w"
    bpf = shlex.quote(c["bpf_probe_flows"])
    # victim NIC lives in netns victim (victim.sh); the process table is shared
    # so stop_capture's host-side pkill still reaches these tcpdumps.
    sess.sudo(sess.nodes["victim"],
              f"ip netns exec victim nohup tcpdump -i any -nn {ts} "
              f"{remote_dir}/victim.pcap {bpf} >/dev/null 2>&1 &")
    for ns in ("attacker", "innocent"):
        sess.sudo(sess.nodes["clients"],
                  f"ip netns exec {ns} nohup tcpdump -i any -nn {ts} "
                  f"{remote_dir}/{ns}.pcap {bpf} >/dev/null 2>&1 &")
    sess.sudo(sess.nodes["router"],
              f"nohup tcpdump -i any -nn {ts} {remote_dir}/bgp.pcap "
              f"{shlex.quote(c['bpf_bgp'])} >/dev/null 2>&1 &")


def stage_logs(sess: E8Session, since_iso: str, out_dir: Path) -> None:
    """E5-style stage evidence (prereg caveat: SCRAM-side stages come from the
    stack's own logs on scram-vm; router install times come from the agent
    journal). Raw saves only; parsing happens in analysis."""
    raw = out_dir / "rawlogs"
    raw.mkdir(exist_ok=True)
    for cname in ("scram-django-1", "scram-celery-worker-1", "scram-celery-beat-1",
                  "scram-translator-1", "scram-gobgp-1"):
        o, e = sess.run(sess.nodes["scram"],
                        f"docker logs --since {since_iso} {cname} 2>&1 | tail -400",
                        timeout=90)
        (raw / f"{cname}.log").write_text((o or "") + (e or ""), encoding="utf-8")
    o, e = sess.sudo(sess.nodes["router"],
                     f"journalctl -u e8-enforce -u e8-gobgp --since '{since_iso}' --no-pager",
                     timeout=90)
    (raw / "router_agent.log").write_text((o or "") + (e or ""), encoding="utf-8")


def stop_capture(sess: E8Session) -> None:
    for role in ("victim", "clients", "router"):
        sess.sudo(sess.nodes[role], "pkill -f 'tcpdump -i any' || true")


def parse_probes(path: Path) -> list[dict]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip()]


def rate(rows: list[dict], lo_ns: int, hi_ns: int) -> dict:
    used = [r for r in rows if not r.get("dropped") and lo_ns <= r["slot_ns"] <= hi_ns]
    ok = sum(1 for r in used if r["ok"])
    return {"attempts": len(used), "ok": ok,
            "rate": round(ok / len(used), 4) if used else None,
            "dropped_slots": sum(1 for r in rows
                                 if r.get("dropped") and lo_ns <= r["slot_ns"] <= hi_ns)}


def crossing(rows: list[dict], ref_ns: int, direction: str) -> dict | None:
    after = [r for r in rows if r["slot_ns"] >= ref_ns and not r.get("dropped")]
    if direction == "drop":
        fails = [r for r in after if not r["ok"]]
        if not fails:
            return None
        oks = [r for r in after if r["ok"] and r["slot_ns"] < fails[0]["slot_ns"]]
        return {"last_ok_ns": oks[-1]["slot_ns"] if oks else None,
                "first_fail_ns": fails[0]["slot_ns"]}
    oks = [r for r in after if r["ok"]]
    if not oks:
        return None
    prev = [r for r in rows if r["slot_ns"] < oks[0]["slot_ns"] and not r.get("dropped")]
    return {"last_fail_ns": prev[-1]["slot_ns"] if prev else None,
            "first_ok_ns": oks[0]["slot_ns"]}


def api_reachable(sess: E8Session, base: str, node: str = "clients") -> bool:
    """401 (needs auth) or 200 both mean the TCP path is open from that node."""
    o, _ = sess.run(sess.nodes[node],
                    f"curl -s -m 5 -o /dev/null -w '%{{http_code}}' {base}/api/v1/entries/",
                    timeout=30)
    code = (o or "").strip()
    return code in ("200", "401", "403")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    ap.add_argument("--condition", required=True, choices=["none", "rtbh", "flowspec"])
    ap.add_argument("--index", type=int, required=True)
    ap.add_argument("--purpose", required=True, choices=["smoke", "pilot", "measurement"])
    ap.add_argument("--seed", type=int, default=20261210)
    ap.add_argument("--window", type=int, default=None,
                    help="trial window seconds (default schedule.duration_s)")
    args = ap.parse_args(argv)

    c = cfg()
    sched = c["schedule"]
    window = args.window or sched["duration_s"]
    post_at, del_at = sched["action_at_s"], sched["release_at_s"]
    assert post_at < del_at < window

    sess = E8Session(args.slice)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    topo = "a" if args.slice == c["slice"]["topo_a"] else "b"
    tid = f"e8-{topo}-{args.purpose}-{args.condition}-{args.index:02d}-{stamp}"
    out_dir = EXP_DIR / "results/raw/e8" / tid
    (out_dir / "pcap").mkdir(parents=True, exist_ok=True)
    (out_dir / "router_snapshots").mkdir(parents=True, exist_ok=True)
    remote_dir = f"/opt/e8/raw/{tid}"
    for role in ("victim", "clients", "router"):
        sess.sudo(sess.nodes[role], f"mkdir -p {remote_dir} && chmod 777 {remote_dir}")

    rng = random.Random(args.seed + args.index)
    jitter = rng.uniform(*sched["gap_s"])
    log(f"{tid} window={window}s post=+{post_at}s delete=+{del_at}s jitter={jitter:.1f}s")

    # 1. pre-trial reset asserts clean state
    log("pre-trial reset ...")
    rst = reset_frr.main(["--slice", args.slice, "--reason", f"pre-{tid}"])
    if rst != 0:
        log("PRE-TRIAL RESET FAILED - trial not started")
        return 2

    chrony_before = chrony(sess, "before", out_dir)
    router_snapshot(sess, "t_pre", out_dir)

    # 2. resolve the actor host/base BEFORE launching anything so no curl probe
    #    delay skews the actor's sleep schedule relative to the probe grid.
    #    Management addressing is an IPv6 literal (bracketed URL); e8-api6.service
    #    (socat v6 :8100 -> v4 :8000) is the v6 front because docker's [::]:8000
    #    publish does not accept connections on this daemon. FABRIC blocks
    #    VM-to-VM management traffic and the data-plane front proved unreachable
    #    from clients-vm (ledger 2026-12-11), so the scram-local fallback is the
    #    expected path; chrony keeps the two clocks ~0.1 ms apart.
    actions = []
    if args.condition != "none":
        cond = c["conditions"][args.condition]
        exp = (datetime.now(timezone.utc) + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = {"actiontype": cond["actiontype"], "comment": cond["comment"],
                   "expiration": exp}
        if cond["actiontype"] == "block":
            payload["route"] = cond["route"]
        else:
            payload["flowspec_route"] = cond["flowspec_route"]
        actions.append({"op": "post", "delay_s": post_at, "payload": payload})
        actions.append({"op": "delete", "delay_s": del_at})  # path resolved by the actor

    actor_host, actor_events_file, base = "clients", f"{remote_dir}/actor.jsonl", \
        f"http://[{sess.nodes['scram'].get_management_ip()}]:8100"
    if actions and not api_reachable(sess, base):
        sess.upload_text(sess.nodes["scram"], ACTOR_SRC, f"{remote_dir}/actor.py")
        actor_host, base = "scram", "http://127.0.0.1:8000"
        if not api_reachable(sess, base, node="scram"):
            log("SCRAM API unreachable from clients-vm AND scram-vm - trial not started")
            return 2
        log("actor on scram-vm (API 127.0.0.1:8000); anchors corrected via chrony offsets")

    # 3. captures, then the actor, then probe runners (actor first: its sleeps
    #    start closest to the window origin; probes stagger <2 s, absorbed by
    #    event-based anchors).
    start_capture(sess, tid, remote_dir)
    clients = sess.nodes["clients"]
    sess.upload_text(clients, PROBE_SRC, f"{remote_dir}/probe.py")
    sess.upload_text(clients, ACTOR_SRC, f"{remote_dir}/actor.py")

    actor_started = time.time()
    if actions:
        stdin_json = json.dumps(
            {"base": base, "token": local_secrets().get("scram_api_token", ""),
             "actions": actions}, separators=(",", ":"))
        runner = sess.nodes[actor_host]
        sess.run(runner,
                 f"printf %s {shlex.quote(stdin_json)} | "
                 f"nohup python3 {remote_dir}/actor.py > {actor_events_file} "
                 f"2>{remote_dir}/actor.err &", timeout=30)

    flows = c["flows"]
    connect_only = set(c["probe"].get("connect_only", ["F-A"]))
    hz = 1000.0 / c["probe"]["interval_ms"]
    probe_started = time.time()
    launches = []
    for name, f in flows.items():
        extra = ""
        if name not in connect_only:
            # keep CR/LF as literal \r \n so the nested ssh command stays one line;
            # probe.py decodes them back with unicode_escape.
            esc = lambda s: (s.replace("\\", "\\\\").replace("\r", "\\r")
                             .replace("\n", "\\n"))
            extra = f" {shlex.quote(esc(f.get('request', 'GET / HTTP/1.0\\r\\n\\r\\n')))}" \
                    f" {shlex.quote(f.get('expect', ''))}"
        launches.append(
            f"ip netns exec {f['netns']} nohup python3 {remote_dir}/probe.py "
            f"{f['dst']} {f['dport']} {hz} {window} {remote_dir}/probe_{name}.jsonl"
            f"{extra} >/dev/null 2>&1 &")
    sess.sudo(clients, " ".join(launches))

    # 3. scheduled router snapshots (workstation timers; evidence, not clock)
    try:
        time.sleep(max(0, post_at + 3 - (time.time() - actor_started)))
        router_snapshot(sess, "t_post_plus3", out_dir)
        time.sleep(max(0, del_at - post_at - 3))
        router_snapshot(sess, "t_delete_plus0", out_dir)
        time.sleep(6)
        router_snapshot(sess, "t_delete_plus6", out_dir)
    except Exception as exc:
        log(f"snapshot schedule hiccup: {exc}")

    # 4. let the window close, stop captures, download everything
    time.sleep(max(0, window + 5 - (time.time() - actor_started)))
    stop_capture(sess)
    stage_logs(sess, datetime.fromtimestamp(probe_started, timezone.utc)
               .strftime("%Y-%m-%dT%H:%M:%SZ"), out_dir)
    if actions:
        for fn in ("actor.jsonl", "actor.err"):
            try:
                sess.download(sess.nodes[actor_host], f"{remote_dir}/{fn}", out_dir / fn)
            except Exception as exc:
                log(f"download {fn}: {exc}")
    for name in flows:
        sess.download(clients, f"{remote_dir}/probe_{name}.jsonl",
                      out_dir / f"probe_{name}.jsonl")
    for role, files in (("victim", ["victim.pcap"]),
                        ("clients", ["attacker.pcap", "innocent.pcap"]),
                        ("router", ["bgp.pcap"])):
        for fn in files:
            try:
                sess.download(sess.nodes[role], f"{remote_dir}/{fn}", out_dir / "pcap" / fn)
            except Exception as exc:
                log(f"pcap download {role}/{fn}: {exc}")
    chrony_after = chrony(sess, "after", out_dir)

    # clean the token-bearing process dir off the VMs
    for role in ("victim", "clients", "router"):
        sess.sudo(sess.nodes[role], f"rm -rf {remote_dir} || true")

    # 5. post-trial reset also asserts clean
    rst2 = reset_frr.main(["--slice", args.slice, "--reason", f"post-{tid}"])

    # 6. verdict (all timestamps below are clients-vm clock when actor_host=clients)
    actor_events = []
    if (out_dir / "actor.jsonl").exists():
        actor_events = [json.loads(l) for l in
                        (out_dir / "actor.jsonl").read_text(encoding="utf-8").splitlines()
                        if l.strip()]
    post_ev = next((e for e in actor_events if e.get("event") == "post"), None)
    del_ev = next((e for e in actor_events if e.get("event") == "delete"), None)

    probe_rows = {n: parse_probes(out_dir / f"probe_{n}.jsonl") for n in flows}
    first_slot = min((r["slot_ns"] for n in flows for r in probe_rows[n]
                      if not r.get("dropped")), default=None)
    if first_slot is None:
        log("no probe rows at all - trial rejected")
        return 1
    # Anchor windows on the actor's RECORDED event times, corrected onto the
    # probe clock (VMs are chrony-linked; offsets are ~0.1 ms, far under the
    # 2 ms budget). Nominal offsets are only a last-resort fallback.
    offs = {r: (chrony_before.get(r, 0.0) + chrony_after.get(r, 0.0)) / 2
            for r in set(chrony_before) | set(chrony_after)}
    spread_ms = max(worst_pair_ms(chrony_before), worst_pair_ms(chrony_after))
    corr_ns = 0
    if actor_host != "clients":
        corr_ns = round((offs.get(actor_host, 0.0) - offs.get("clients", 0.0)) * 1e9)
    if post_ev:
        post_ns = post_ev["t_sent_ns"] + corr_ns
        del_ns = del_ev["t_sent_ns"] + corr_ns if del_ev else None
    else:
        post_ns = first_slot + int(post_at * 1e9)
        del_ns = first_slot + int(del_at * 1e9)

    verdict = {"trial_id": tid, "accepted": True, "problems": []}
    b_lo, b_hi = post_ns - int((post_at + 5) * 1e9), post_ns - int(2 * 1e9)
    act_lo, act_hi = post_ns + int(1_000_000_000), (del_ns or post_ns) - int(1_000_000_000)
    rec_lo, rec_hi = (del_ns or post_ns) + int(1e9), (del_ns or post_ns) + int(6e9)
    for name, rows in probe_rows.items():
        stats = {"baseline": rate(rows, b_lo, b_hi), "during": rate(rows, act_lo, act_hi),
                 "recovery": rate(rows, rec_lo, rec_hi)}
        if args.condition != "none" and name == "F-A":
            stats["crossing_drop"] = crossing(rows, post_ns, "drop")
            if del_ns:
                stats["crossing_restore"] = crossing(rows, del_ns, "restore")
        verdict.setdefault("per_flow", {})[name] = stats
        b = stats["baseline"]
        if b["attempts"] < 10 or (b["rate"] or 0) < sched["baseline_min_rate"]:
            verdict["accepted"] = False
            verdict["problems"].append(f"{name}: baseline {b['ok']}/{b['attempts']}")
        frac = b["dropped_slots"] / max(1, b["attempts"] + b["dropped_slots"])
        if frac > sched["max_dropped_probe_slots"]:
            verdict["accepted"] = False
            verdict["problems"].append(f"{name}: {frac:.1%} probe slots dropped")

    if args.condition in ("rtbh", "flowspec"):
        fa = verdict["per_flow"]["F-A"]
        if fa["during"]["rate"] is None or fa["during"]["rate"] > 0.01:
            verdict["accepted"] = False
            verdict["problems"].append(f"F-A suppression rate {fa['during']['rate']}")
        for flow, want in (("F-A", True), ("F-B", True),
                           ("F-C", args.condition == "flowspec")):
            rec = verdict["per_flow"][flow]["recovery"]["rate"]
            if want and (rec is None or rec < sched["baseline_min_rate"]):
                verdict["accepted"] = False
                verdict["problems"].append(f"{flow} recovery rate {rec}")
        cd, cr = fa.get("crossing_drop"), fa.get("crossing_restore")
        if not cd or not cr:
            verdict["accepted"] = False
            verdict["problems"].append("no clean drop/restore crossing in F-A probes")
        else:
            pad = spread_ms  # honest cross-clock uncertainty on the anchor
            hi = (cd["first_fail_ns"] - post_ns) / 1e6 + pad
            lo = max(0.0, ((cd["last_ok_ns"] or post_ns) - post_ns) / 1e6 - pad)
            verdict["M3_ms_interval"] = [round(lo, 1), round(hi, 1)]
            verdict["M4_ms_interval"] = [
                round(max(0.0, ((cr["last_fail_ns"] or del_ns) - del_ns) / 1e6 - pad), 1),
                round((cr["first_ok_ns"] - del_ns) / 1e6 + pad, 1)]
        if args.condition == "flowspec":
            for flow in ("F-B", "F-C"):
                r = verdict["per_flow"][flow]["during"]["rate"]
                if r is None or r < sched["baseline_min_rate"]:
                    verdict["accepted"] = False
                    verdict["problems"].append(f"{flow} not selective under flowspec: {r}")

    verdict["post_reset_ok"] = rst2 == 0
    if not verdict["post_reset_ok"]:
        verdict["accepted"] = False
        verdict["problems"].append("post-trial reset failed")
    if spread_ms > c["clock"]["max_offset_ms"]:
        verdict["accepted"] = False
        verdict["problems"].append(f"clock spread {spread_ms:.2f} ms exceeds "
                                   f"{c['clock']['max_offset_ms']} ms budget")

    manifest = {
        "trial_id": tid, "purpose": args.purpose, "condition": args.condition,
        "index": args.index, "seed": args.seed, "router_kind": c["router_kind"],
        "slice": args.slice, "slice_id": sess.slice.get_slice_id(),
        "lease_end": sess.slice.get_lease_end(), "topology": f"topo-{topo}",
        "nodes": {r: {"site": n.get_site()} for r, n in sess.nodes.items()},
        "fabric_yaml_sha256": sha256(EXP_DIR / "config/fabric.yaml"),
        "deployed_stack": "SCRAM f78a0a5 + lab delta; tarball sha256 recorded "
                          "on the VM (/opt/e8/scram-app.tgz.sha256) with a "
                          "local sidecar next to the tgz; compose order "
                          "compose.yml + compose.override.local.yml + "
                          "compose.fabric.yml; docs service behind e8-off "
                          "profile (10 GB disk cap, R-14)",
        "prereg": "notes/prereg-e8-frr.md",
        "actor_host": actor_host,
        "clock": {"protocol": "clients-vm single clock (probes+actor)"
                            if actor_host == "clients"
                            else "probes clients-vm, actor scram-vm (chrony-linked)",
                  "offsets_s": offs, "worst_pair_spread_ms": round(spread_ms, 4),
                  "max_offset_ms": c["clock"]["max_offset_ms"],
                  "actor_to_probe_corr_ns": corr_ns,
                  "jitter_gap_s": round(jitter, 3)},
        "window_s": window, "post_at_s": post_at, "release_at_s": del_at,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=2), encoding="utf-8")
    log(f"{tid}: ACCEPTED={verdict['accepted']} problems={verdict['problems']}")
    if "M3_ms_interval" in verdict:
        log(f"M3={verdict['M3_ms_interval']}ms M4={verdict['M4_ms_interval']}ms")
    log(f"artifacts -> {out_dir}")
    return 0 if verdict["accepted"] else 1


if __name__ == "__main__":
    sys.exit(main())
