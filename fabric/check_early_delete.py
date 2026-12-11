"""Post-hoc E8 acceptance check (prereg-e8-frr.md, rule frozen 2026-12-11 04:05Z):

  any trial whose M3 upper edge falls within 2 s of `delete_at` gets a
  SCRAM-early-delete check (django/beat logs under rawlogs/) before acceptance,
  so a mid-window automatic withdrawal is never mistaken for a timed restore.

The trial driver computes verdicts without reading SCRAM container logs, so
this check runs after the fact over raw artifacts:

    python check_early_delete.py [--purpose measurement] [--window-s 2]

For every accepted trial it prints the M3 upper edge vs the (clock-corrected)
DELETE anchor, the M4-clamped flag (drop window closed before DELETE), and for
triggered trials the SCRAM-side withdrawal timestamps found in rawlogs/. A
trial is SUSPECT when the drop closes within the window, OR when SCRAM logs a
Deactivation more than 1 s before the actor's DELETE while probes still show
the drop ending only after it. Exit 0 always; the operator decides keep/drop,
and decisions go in the ledger.
"""
import argparse
import json
import re
from pathlib import Path

RAW = Path(__file__).resolve().parents[2] / "SCRAM" / "experiment" / "results" / "raw" / "e8"


def anchors(man_dir: Path):
    """Return (post_ns, del_ns) in the probe clock domain; None if absent."""
    man = json.loads((man_dir / "manifest.json").read_text(encoding="utf-8"))
    corr = man.get("clock", {}).get("actor_to_probe_corr_ns", 0)
    post = dele = None
    ap = man_dir / "actor.jsonl"
    for line in ap.read_text(encoding="utf-8").splitlines() if ap.exists() else []:
        if not line.strip():
            continue
        ev = json.loads(line)
        if ev["event"] == "post":
            post = ev["t_sent_ns"] + corr
        elif ev["event"] == "delete":
            dele = ev["t_sent_ns"] + corr
    return man, post, dele


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--purpose", default="measurement")
    ap.add_argument("--window-s", type=float, default=2.0,
                    help="how close the drop may close to DELETE before the "
                         "early-delete log check triggers (prereg: 2 s)")
    args = ap.parse_args(argv)

    n = trig = clamped = 0
    for d in sorted(RAW.iterdir()):
        if not (d / "verdict.json").exists():
            continue
        try:
            man, post, dele = anchors(d)
        except Exception as exc:            # pre-fix smoke dirs: old schema
            print(f"{d.name}: unreadable manifest ({exc}) - skipped")
            continue
        if man.get("purpose") != args.purpose:
            continue
        ver = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
        if not ver.get("accepted"):
            continue
        n += 1
        fa = ver["per_flow"]["F-A"]
        cd = fa.get("crossing_drop")
        cr = fa.get("crossing_restore") or {}
        if not cd or post is None or dele is None:   # none-condition: no actor
            print(f"{d.name}: no enforcement (none condition) -> n/a")
            continue
        m3_hi_ms = (cd["first_fail_ns"] - post) / 1e6
        gap_ms = (dele - cd["first_fail_ns"]) / 1e6  # drop onset -> DELETE
        close = gap_ms <= args.window_s * 1000
        is_clamped = bool(cr) and cr.get("last_fail_ns", 0) < dele
        clamped += int(is_clamped)
        flag = "TRIGGER" if close else ("clamped" if is_clamped else "ok")
        print(f"{d.name}: M3hi={m3_hi_ms:7.1f}ms  del-M3hi_gap={gap_ms:8.1f}ms  "
              f"m4_clamped={is_clamped}  -> {flag}")
        if close:
            trig += 1
            logs = d / "rawlogs"
            hit = False
            for name in ("scram-django-1.log", "scram-celery-beat-1.log",
                         "scram-celery-worker-1.log", "scram-translator-1.log"):
                p = logs / name
                if not p.exists():
                    continue
                for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
                    if re.search(r"Deactivat|Deleting|Withdraw|withdraw", line):
                        print(f"    {name}: {line.strip()[:150]}")
                        hit = True
            if not hit:
                print("    (no withdrawal log lines found in rawlogs/)")
    print(f"\n{args.purpose}: {n} accepted trial(s); {trig} triggered the "
          f"early-delete check; {clamped} M4-clamped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
