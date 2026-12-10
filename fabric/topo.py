"""Provision E8 topology A (single site, one VM per role) or B (WAN control plane).

Everything the experiment needs is decided BEFORE submit, because a fresh FABRIC
reservation costs 5-10 minutes: four VMs, one data network per segment, the right
number of NIC ports, and a 16-hour lease.

    python topo.py --topo a            # submit, wait, write inventory
    python topo.py --topo a --dry-run  # build the request, validate, do not submit
    python topo.py --topo a --destroy  # delete the slice
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import E8Session, cfg, fab, log  # noqa: E402

# NIC_Basic = SharedNIC-ConnectX-6, one port per card. Our project lacks the
# SmartNIC tags, so NIC_ConnectX_5/6 (SmartNICs) are rejected by PDP (ruling R-5).
NIC_MODEL = "NIC_Basic"
PORTS_PER_CARD = 1


def build(topo: str, name: str, lease_hours: int | None = None):
    c = cfg()
    sites = c["sites"][f"topo_{topo}"]
    lease_hours = lease_hours or c["lease_hours"]

    fablib = fab()
    sl = fablib.new_slice(name=name)

    seg_ifaces: dict[str, list] = {seg: [] for seg in c["segments"]}
    for role, spec in c["nodes"].items():
        assert spec["cores"] <= 2 and spec["ram"] <= 10 and spec["disk"] <= 10, (
            f"{role}: project policy (no VM.NoLimit* tags) caps VMs at "
            f"2 cores / 10 GB RAM / 10 GB disk, got {spec}"
        )
        node = sl.add_node(name=spec["fablib"], site=sites[role], cores=spec["cores"],
                           ram=spec["ram"], disk=spec["disk"], image=c["image"])
        # NIC_Basic hands out one port per card; the ports go to the segments in
        # the order listed in fabric.yaml.
        cards = -(-len(spec["nics"]) // PORTS_PER_CARD)
        free: list = []
        for n in range(cards):
            comp = node.add_component(model=NIC_MODEL, name=f"nic{n + 1}")
            free.extend(comp.get_interfaces())
        assert len(free) >= len(spec["nics"]), (
            f"{role}: asked {cards}x {NIC_MODEL}, got {len(free)} interfaces "
            f"for {len(spec['nics'])} segments"
        )
        for seg, iface in zip(spec["nics"], free):
            seg_ifaces[seg].append(iface)
            iface._e8 = (role, seg)  # remembered for the inventory below

    for seg, spec in c["segments"].items():
        ifs = seg_ifaces[seg]
        assert len(ifs) == 2, (
            f"segment {seg}: expected exactly 2 attached interfaces, got {len(ifs)} "
            f"({[i._e8 for i in ifs]}) - a NIC mapping is wrong, refusing to submit"
        )
        ntype = "L2Bridge"
        if topo == "b" and seg == "to-scram":
            # The WAN leg is the only cross-site segment in Topo-B: same addressing,
            # real propagation delay between scram-vm and router-vm.
            ntype = "L2STS"
        sl.add_l2network(name=seg, interfaces=ifs, type=ntype)

    return fablib, sl, seg_ifaces


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--topo", choices="ab", default="a")
    ap.add_argument("--name", default=None)
    ap.add_argument("--lease-hours", type=int, default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--destroy", action="store_true")
    args = ap.parse_args(argv)

    c = cfg()
    name = args.name or c["slice"][f"topo_{args.topo}"]

    if args.destroy:
        fablib = fab()
        try:
            fablib.delete_slice(name)
            log(f"deleted slice {name}")
        except Exception as e:  # noqa: BLE001
            log(f"delete_slice({name}) failed: {e}")
            return 1
        return 0

    fablib, sl, seg_ifaces = build(args.topo, name, args.lease_hours)

    print(json.dumps({
        "slice": name,
        "topo": args.topo,
        "sites": c["sites"][f"topo_{args.topo}"],
        "lease_hours": args.lease_hours or c["lease_hours"],
        "nodes": {r: s["fablib"] for r, s in c["nodes"].items()},
        "segments": {seg: [f"{i._e8[0]}:{i._e8[1]}" for i in ifs]
                     for seg, ifs in seg_ifaces.items()},
    }, indent=2))

    if args.dry_run:
        ok, err = fablib.validate_slice(sl) if hasattr(fablib, "validate_slice") else (True, None)
        log(f"dry run: validation={ok} {err or ''}")
        return 0 if ok else 1

    lease = args.lease_hours or c["lease_hours"]
    log(f"submitting slice {name} (lease {lease} h) ...")
    sl.submit(wait=True, wait_timeout=1800, lease_in_hours=lease)
    # fablib 2.0.9 Slice has no refresh(); get_slice() re-reads from the orchestrator.
    sl = fablib.get_slice(name)
    log(f"state={sl.get_state()} lease_end={sl.get_lease_end()}")

    sess = E8Session(name)
    inv = sess.write_inventory()
    log(f"inventory -> {inv}")
    for role, node in sess.nodes.items():
        log(f"  {role:8} site={node.get_site():5} mgmt={node.get_management_ip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
