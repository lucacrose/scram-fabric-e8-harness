"""E8 pilot runner (prereg-e8-frr.md): warm-ups + N trials per condition.

    python run_e8_pilot.py [--purpose pilot] [--per-condition 5] [--warmups 3]
                           [--seed 20261210] [--slice scram-e8-a]

Warm-ups run with --purpose smoke (never pooled into pilot stats). Conditions
are interleaved round-robin so one degraded link cannot bias a single
condition. Stops after 3 consecutive rejected trials: that is a systematic
problem, and lease time is scarce (plan hygiene rule).
"""
from __future__ import annotations

import argparse
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import cfg, log  # noqa: E402
import run_e8_trial  # noqa: E402

CONDS = ["none", "rtbh", "flowspec"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    ap.add_argument("--purpose", default="pilot", choices=["pilot", "measurement"])
    ap.add_argument("--per-condition", type=int,
                    default=cfg()["schedule"]["pilot_trials"])
    ap.add_argument("--warmups", type=int, default=cfg()["schedule"]["warmups"])
    ap.add_argument("--seed", type=int, default=20261210)
    args = ap.parse_args(argv)

    rng = random.Random(args.seed)
    order = []
    for i in range(args.per_condition):          # interleaved: one of each per round
        round_ = CONDS[:]
        rng.shuffle(round_)
        order += [(cond, i) for cond in round_]
    warm = [(CONDS[i % len(CONDS)], -1 - i) for i in range(args.warmups)]

    results = []
    fails_in_row = 0
    for cond, idx in warm + order:
        purpose = "smoke" if idx < 0 else args.purpose
        rc = run_e8_trial.main(["--slice", args.slice, "--condition", cond,
                                "--index", str(max(0, idx)), "--purpose", purpose,
                                "--seed", str(args.seed)])
        results.append((cond, max(0, idx), rc))
        fails_in_row = fails_in_row + 1 if rc != 0 else 0
        if fails_in_row >= 3:
            log("3 consecutive failures - stopping the round, investigating first")
            break
        gap = rng.uniform(*cfg()["schedule"]["gap_s"])
        log(f"gap {gap:.1f}s before next trial")
        time.sleep(gap)

    n_ok = sum(1 for _, _, rc in results if rc == 0)
    log(f"{args.purpose} round done: {n_ok}/{len(results)} trials accepted")
    for cond, idx, rc in results:
        log(f"  {cond}[{idx}] -> rc={rc}")
    return 0 if n_ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
