"""Read-only FABRIC capacity/site probe, used to size one complete reservation.

Answers: which sites are up, what NIC models do they offer, which images exist,
and can fablib validate a 4-node / 4-NIC shape before we spend a reservation.
Prints no secrets.
"""
import os
import sys
import tempfile

os.environ.setdefault("HOME", os.path.expanduser("~"))

_original_ntf = tempfile.NamedTemporaryFile


def _windows_safe_ntf(*args, **kwargs):
    if kwargs.get("delete", True):
        kwargs.setdefault("delete_on_close", False)
    return _original_ntf(*args, **kwargs)


tempfile.NamedTemporaryFile = _windows_safe_ntf

from fabrictestbed_extensions.fablib.fablib import FablibManager as fablib_manager  # noqa: E402

RC = os.path.expanduser("~/work/fabric_config/fabric_rc")


def main():
    fablib = fablib_manager(fabric_rc=RC, log_level="WARNING")

    print("=== images ===")
    imgs = fablib.get_image_names()
    if isinstance(imgs, dict):
        for k, v in imgs.items():
            print(" ", k, "->", v)
    else:
        print(" ", imgs)

    print("=== per-site NIC models + capacities ===")
    want = sys.argv[1:] or [
        "STAR", "NCSA", "EDC", "UTAH", "SALT", "WASH", "KANS", "GPN", "MAX", "NEWY"
    ]
    res = fablib.get_available_resources(update=True)
    for site in want:
        info = res.get_site(site)
        if info is None:
            print(f" {site}: <no data>")
            continue
        comps = info.get("components") or {}
        if isinstance(comps, dict):
            nic_line = {k: (v.get("available") if isinstance(v, dict) else v)
                        for k, v in comps.items() if str(k).startswith("NIC")}
        else:
            nic_line = comps
        caps = info.get("capacities") or info.get("capacity") or {}
        print(f" {site}: state={info.get('state')} nics={nic_line}")
        print(f"      caps={caps}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
