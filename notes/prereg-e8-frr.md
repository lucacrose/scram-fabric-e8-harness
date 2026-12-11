# E8 pre-registration (FABRIC)

Written 2026-12-10T22:40Z, before the E8 pilot and long before any
`purpose=measurement` trial. Nothing in this note was written after looking at
E8 measurement results. E8 repeats E3 (RTBH vs FlowSpec) on the FABRIC testbed;
the SCRAM stack is byte-identical to the Pass 20 lab tree
(`topic/fern/flowspec-demo` @ `f78a0a5` + the uncommitted lab delta, verified
restorable from
`Documents/Code/backup/scram-pass20-20261210T220908Z/`).

Plan of record: `FABRIC/E8_FRR_EXECUTION_PLAN.md`. Rulings ledger:
`FABRIC/.sdd/E8_FRR_EXECUTION_PLAN/progress.md` (R-1..R-15 apply).

## Amendment log (all amendments predate any pilot or measurement trial)

- 2026-12-11T00:02Z **Pivot executed** (plan's frozen pivot rule): FRR FlowSpec
  install never worked on Ubuntu 24.04 (frr 8.4.4 zebra SIGABRTs on
  iptc/ipset install; upstream frr-9.1/10.0 zebra has no netfilter linkage at
  all). First attempt 2026-12-10T23:50Z, pivot decision 00:02Z - inside the
  60-minute window. The router plane is now **gobgpd 4.8.0 + nftables enforcement
  agent** (0.5 s poll: FlowSpec NLRI -> `inet e8_fs` forward-hook counter-drop;
  RTBH next-hop `100::1` -> kernel blackhole route). Every manifest carries
  `router_kind: "linux-nft"`; no `router_kind: "frr"` trial exists.
- 2026-12-11T01:10Z **Clock protocol amended** (see below): FABRIC blocks
  VM-to-VM management traffic, so the actor cannot live on clients-vm; it runs
  on scram-vm and its *recorded* event timestamps are corrected onto the probe
  clock using measured chrony offsets (worst pair spread 0.10 ms in gate
  evidence, budget 2 ms).
- 2026-12-11T01:10Z evidence commands amended for the linux-nft plane
  (nft/gobgp instead of vtysh/ipset/iptables).

## Setup that is fixed here

- **Slice:** `scram-e8-a` (Topo-A), all four nodes at STAR, image
  `default_ubuntu_24`, 2 cores / 8 GB / 10 GB, NIC_Basic. Per-role VMs:
  scram (Pass 20 compose stack, gobgp on `2001:db8:ff::2` via ipvlan),
  router (gobgpd 4.8.0 `e8-gobgp.service` + `e8_enforce.py` agent
  `e8-enforce.service`, AS 1234, iBGP to gobgp incl. SAFI 133, blackhole
  `100::1/128`, netns-forward hook on both ingress segments), clients (netns
  `attacker`/`innocent`), victim (E3 `rover/victim.py`, TCP 22/80, UDP 53).
  Single source of truth: `experiment/config/fabric.yaml` (`router_kind:
  linux-nft`); drift test `tests/test_fabric_config.py` must be green before
  any trial.
- **Conditions:** `none`, `rtbh` (SCRAM `block`, next hop `100::1`),
  `flowspec` (SCRAM `filter`, condition dst+proto+dport, discard semantics).
- **Flows:** F-A attacker→victim TCP 22 (attack), F-B attacker→victim TCP 80,
  F-C innocent→victim TCP 80. Same addressing as the local lab (GOAL §12).
- **Clock protocol:**
  1. all three probe runners live on clients-vm (one probe clock);
  2. the action actor (POST/DELETE of the SCRAM API) runs on scram-vm and logs
     `t_sent_ns`/`t_done_ns` per event; these recorded events, not nominal
     schedule offsets, anchor every window;
  3. chrony runs on every VM (`/etc/chrony/conf.d/e8.conf`); offsets are
     parsed before and after each trial; the actor anchors are shifted onto the
     probe clock by the offset difference (µs-scale here); every trial manifest
     carries `clock.offsets_s`, `clock.worst_pair_spread_ms` and the applied
     correction; trials with pair spread above `clock.max_offset_ms: 2` are
     rejected.
- **Time to effect (M3):** interval `[last_ok - T_A0, first_fail - T_A0]` on
  the probe clock, where `T_A0` is the actor's recorded POST send time
  (chrony-corrected) plus the measured cross-clock spread as padding.
  Detection resolution is the probe interval: `probe.interval_ms: 10`
  (100/s per flow), so every M3/M4 is reported as an interval, not a point.
  M4 mirrors this around the recorded DELETE event.
- **Trial frame:** 60 s window, POST at ~t0+10 s, DELETE at ~t0+40 s (actual
  times are the actor events); 10 accepted trials per condition on Topo-A
  (30 measurement trials), seeded interleaved order, 3 warm-ups excluded;
  pilot is 5 per condition (matches E3's pilot basis).
- **Acceptance:** `reset_frr.py` clean before and after (all three views zero:
  Django entries, gobgp RIBs on both sides (unicast + flowspec SAFIs), router
  kernel state: no `e8_fs` nft rules, no non-self blackholes), BGP Established
  (v4-JSON `session_state == 6`), reachability 100% pre-window, no stray probe
  runners survived the sweep, chrony pair spread <= 2 ms, >= 99% baseline probe
  delivery per flow, <= 5% dropped probe slots. `analysis` excludes anything
  not `purpose`-matched, exactly as E3.
- **Captures:** tcpdump inside each netns and on victim's data NIC
  (`results/raw/e8/<trial>/pcap/`) plus a BGP pcap on the router; the
  linux-nft router side is additionally evidenced by
  `gobgp global rib -a ipv6{,-flowspec}` + `nft list table inet e8_fs` +
  `ip -6 route show table all | grep blackhole` snapshots around the window.

## Expected outcomes (predicted before running)

| Flow | none | rtbh | flowspec (dst+tcp+dport 22, discard) |
| --- | --- | --- | --- |
| F-A | delivered | blocked | blocked |
| F-B | delivered | blocked | delivered |
| F-C | delivered | **blocked** (collateral) | delivered |

- **H1 (effective):** F-A suppression ~100% under both `rtbh` and `flowspec`
  within a second of POST. Expected to reproduce E3.
- **H2 (selective):** under `flowspec` F-B/F-C stay at baseline while F-A is
  dropped; under `rtbh` F-C is collateral. Same expectation as E3 - on the
  linux-nft plane this also checks that the FlowSpec filter's nft mirror is
  selectivity-equivalent to pe1's embedded filter.
- **H3 (timely):** medians of M3 (and M4, time to restore) for `rtbh` vs
  `flowspec` comparable: bootstrap 95% interval of the median difference inside
  the margin below. **Prediction restated at pivot (before the pilot):** the
  linux-nft router applies both conditions through the same 0.5 s agent poll,
  so M3/M4 medians for `rtbh` and `flowspec` are expected to be comparable and
  dominated by SCRAM pipeline + poll phase (sub-second); H3 is expected to
  *pass*, but a slower path for either condition (e.g. SCRAM withdrawal
  handled on the 30 s celery-beat tick rather than the request path) makes H3
  fail and says so. The original FRR prediction (synchronous zebra install)
  is withdrawn with the pivot and never pooled.

## H3 equivalence margin (rule declared before the pilot)

`margin_ms = max(200 ms, 3 x pooled within-condition SD of M3 over the E8 pilot
trials)`, rounded up to the next 50 ms; pilot = 5 accepted trials per condition,
warm-ups excluded. Same rule as E3 so the two tables are methodologically
identical. Pilot basis, to be filled by the pilot round before any measurement
run starts (this file is frozen at that moment):

| condition | pilot M3 median | pilot M3 SD |
| --- | --- | --- |
| rtbh | 587.5 ms | 199.1 ms |
| flowspec | 415.7 ms | 108.4 ms |

Pilot round 2026-12-11 03:18-04:00Z: 18/18 accepted (3 warm-ups + 5/condition,
seed 20261210, interleaved, zero rejections). Pooled within-condition SD =
160.3 ms, 3x = 481 ms.

Frozen margin: **500 ms** (200 ms floor raised by the pilot; 481 rounded up to
the next 50). Pinned in `config/fabric.yaml` `schedule.h3_margin_ms` at
2026-12-11 04:05Z, before any `purpose: measurement` trial. **This file is
frozen at that moment; every sentence above line 122 predates the pilot.**

## Known measurement caveats recorded before the run

- Probe loss floor on FABRIC is unknown before the pilot; acceptance uses the
  same >= 99% rule as E3 and reports counts, not bare percentages.
- Router enforcement is polled at 0.5 s, so M3/M4 intervals carry a 0-0.5 s
  quantization from the agent cycle on top of probe-grid resolution; the nft
  rule counters and agent journal give install timestamps on the router's own
  clock. SCRAM-side stage decomposition (E5-style S1-S4) is limited to stages
  whose clocks are co-located: S1 API+queue and S2 translator are cross-VM and
  are reported from SCRAM's own stage logs on scram-vm only; S4
  (announce->installed) is measured on the router's clock via the nft snapshot
  pair and agent journal. Cross-VM sub-offset differences are noise, stated as
  such.
- The 2026-12-11 00:54Z pipeline probe observed one SCRAM *withdrawal* that
  took ~40 s (vs <1 s usually), consistent with a celery-beat-tick path; if the
  pilot shows a bimodal M4 (request-path vs beat-tick withdrawal), M4 is
  reported as the full distribution, not a single median, and the beat cadence
  (30 s) is cited as the mechanism.
   Pilot observation (rtbh-04, 03:59Z): an M4 interval with left edge 0.0 arises when
   the SCRAM withdrawal lands *while F-A is still blackholed* - the drop window ends
   at the delete, so the restore interval is clamped to its floor by construction,
   not by measurement error. Floor convention (frozen here, pre-measurement): the
   left edge of a clamped M4 interval is reported as 0.0, but its resolution floor
   is stated as ~10 ms (probe cadence) plus the clock budget, and such trials are
   separately counted in the M4 distribution (clamped vs measured), because a
   near-zero M4 there reflects SCRAM finishing the delete before the probe grid saw
   the drop stabilize. Related acceptance rule (added here, before any measurement
   trial): any trial whose M3 upper edge falls within 2 s of `delete_at` gets a
   SCRAM-early-delete check (django/beat logs under rawlogs/) before acceptance,
   so a mid-window automatic withdrawal is never mistaken for a timed restore.
- NIC_Basic is a shared NIC; per-VM 2 vCPU may make SCRAM itself slower than
  the laptop lab. VM sizes are in every manifest so virtualization cost is
  attributable, per GOAL §12 pitfalls.
- Topo-B (cross-site) is a separate reservation with its own manifest and lease
  window; no Topo-A trial may be pooled with a Topo-B trial in one median.
