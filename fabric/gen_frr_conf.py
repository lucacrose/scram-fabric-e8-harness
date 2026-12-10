"""Render /etc/frr/frr.conf from fabric.yaml + the router's resolved interface names.

Run on the workstation (via setup_all.py) or on router-vm:
    python3 gen_frr_conf.py <fabric.yaml> [--ifaces to-attacker=eth1,...]

`local-install` is FRR's per-interface FlowSpec install knob (docs: BGP/Flowspec/
Per-interface configuration). The ingress segments are exactly the ones marked
`flowspec_ingress: true` in fabric.yaml - the same interfaces that carry an
ingress filter in the local SR-SIM lab (rover/pe1.partial.cfg).
"""
from __future__ import annotations

import argparse
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEMPLATE = HERE.parent / "frr" / "frr.conf.tmpl"


def render(fabric_yaml: Path, ifaces: dict[str, str] | None = None) -> str:
    import yaml

    cfg = yaml.safe_load(io.open(fabric_yaml, encoding="utf-8"))
    bgp, segs = cfg["bgp"], cfg["segments"]

    install_lines = []
    for name, spec in segs.items():
        if not spec.get("flowspec_ingress"):
            continue
        ifname = (ifaces or {}).get(name)
        if not ifname:
            # No resolved name (e.g. pre-provisioning drift test): keep the
            # segment name so the template still renders for inspection.
            ifname = name
        install_lines.append(f"  local-install {ifname}")
    if not install_lines:
        install_lines = ["  local-install any"]

    text = io.open(TEMPLATE, encoding="utf-8").read()
    subs = {
        "{{HOSTNAME}}": cfg["nodes"]["router"]["hostname"],
        "{{LOCAL_AS}}": str(bgp["local_as"]),
        "{{ROUTER_ID}}": str(bgp["router_id"]),
        "{{SCRAM_IP}}": segs["to-scram"]["scram_ip"],
        "{{ADVERTISE_INTERVAL}}": str(bgp.get("advertise_interval_s", 0)),
        "{{RTBH_NEXTHOP}}": bgp["rtbh_next_hop"],
        "{{LOCAL_INSTALL_LINES}}": "\n".join(install_lines),
    }
    for k, v in subs.items():
        text = text.replace(k, v)
    if "{{" in text:
        raise SystemExit(f"unreplaced placeholder in {TEMPLATE}")
    return text


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("fabric_yaml", nargs="?", default=str(
        Path.home() / "Documents/Code/Github/SCRAM/experiment/config/fabric.yaml"))
    ap.add_argument("--ifaces", default="",
                    help="comma list SEG=OSNAME, e.g. to-attacker=enp97s0f0")
    ap.add_argument("--out", default="-", help="output file, - for stdout")
    args = ap.parse_args(argv)

    ifaces = {}
    if args.ifaces:
        for pair in args.ifaces.split(","):
            k, _, v = pair.partition("=")
            ifaces[k.strip()] = v.strip()

    text = render(Path(args.fabric_yaml), ifaces)
    if args.out == "-":
        sys.stdout.write(text)
    else:
        io.open(args.out, "w", encoding="utf-8", newline="\n").write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
