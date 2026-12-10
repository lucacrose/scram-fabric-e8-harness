"""Site chooser for E8: prints NIC availability + free cores/RAM per candidate site.

Usage: python probe_sites.py [SITE ...]
"""
import os
import sys
import tempfile

os.environ.setdefault("HOME", os.path.expanduser("~"))
_orig = tempfile.NamedTemporaryFile


def _ntf(*a, **k):
    if k.get("delete", True):
        k.setdefault("delete_on_close", False)
    return _orig(*a, **k)


tempfile.NamedTemporaryFile = _ntf

from fabrictestbed_extensions.fablib.fablib import FablibManager as fablib_manager  # noqa: E402

DEFAULT = ["STAR", "NCSA", "EDC", "UTAH", "SALT", "WASH", "KANS", "MAX", "NEWY", "GPN", "INDI", "CIEN"]


def main():
    fab = fablib_manager(fabric_rc=os.path.expanduser("~/work/fabric_config/fabric_rc"),
                         log_level="WARNING")
    res = fab.get_available_resources(update=True)
    sites = sys.argv[1:] or DEFAULT
    rows = []
    for s in sites:
        d = res.get_site(s) or {}
        comps = d.get("components") or {}
        nic = {k: v.get("available") for k, v in comps.items() if "NIC" in k}
        rows.append((s, d.get("state"), d.get("cores_available"), d.get("ram_available"),
                     d.get("disk_available"), nic, d.get("ptp_capable")))
    print(f"{'SITE':6} {'STATE':8} {'CORES':>6} {'RAM':>6} {'DISK':>7}  PTP  NICS")
    for s, st, c, r, dk, nic, ptp in rows:
        print(f"{s:6} {str(st):8} {str(c):>6} {str(r):>6} {str(dk):>7}  {str(ptp):5} {nic}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
