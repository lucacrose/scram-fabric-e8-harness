"""Read-only FABRIC probe: does auth work, what slices exist, what's the lease state?

Prints NO secrets. Safe to run repeatedly.
"""
import os
import sys
import io
import tempfile

os.environ.setdefault("HOME", os.path.expanduser("~"))

# The notebook's Windows workaround: paramiko/fablib use NamedTemporaryFile
# with delete=True, which cannot be reopened on Windows.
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
    print("project_id:", fablib.get_project_id())
    try:
        print("project name:", fablib.get_project_name())
    except Exception as e:  # noqa: BLE001
        print("project name unavailable:", type(e).__name__, e)

    slices = fablib.get_slices()
    print("slices in project:", len(slices))
    for s in slices:
        print("----")
        print("  name   :", s.get_name())
        print("  id     :", s.get_slice_id())
        print("  state  :", s.get_state())
        print("  lease  :", s.get_lease_expiration())
        for n in s.get_nodes():
            print("   node  :", n.get_name(), n.get_site(), n.get_state(),
                  [(i.get_name(), i.get_layer_name(), i.get_ip()) for i in n.get_interfaces()])
    return 0


if __name__ == "__main__":
    sys.exit(main())
