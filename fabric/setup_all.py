"""Set up every E8 VM in place: common base, role scripts, config, harness repo.

    python setup_all.py [--slice scram-e8-a] [--roles router,clients,victim,scram]

Design:
  - Each VM clones the PUBLIC harness repo into /opt/e8/harness (this doubles as
    the Gate P0 check that the repo is cloneable from a remote Linux host).
  - fabric.yaml (single source of truth) and the SCRAM app tarball are uploaded
    from the workstation via fablib; nothing sensitive transits GitHub.
  - Segment interfaces are identified by MAC (fablib reports them), not name.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from e8lib import E8Session, cfg, local_secrets, log  # noqa: E402
from make_scram_tarball import build as build_tarball  # noqa: E402

REPO_URL = "https://github.com/lucacrose/scram-fabric-e8-harness.git"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

ROLE_SCRIPT = {
    "router": "setup/router.sh",
    "clients": "setup/clients.sh",
    "victim": "setup/victim.sh",
    "scram": "scram_deploy/setup_scram_vm.sh",
}


def ifaces_env(sess: E8Session, role: str) -> str:
    lines = [f"ROLE={role}"]
    node = sess.nodes[role]
    for i in node.get_interfaces():
        net = i.get_network()
        if net is None:
            continue  # management interface, or unattached port
        # Shell-safe names: segment `to-scram` -> var MAC_to_scram.
        lines.append(f"MAC_{net.get_name().replace('-', '_')}={i.get_mac()}")
    return "\n".join(lines) + "\n"


def prep_node(sess: E8Session, role: str, tarball: Path | None) -> None:
    node = sess.nodes[role]
    log(f"[{role}] staging files ...")
    # /opt/e8 must be writable by the node user (git clone) and by root scripts.
    user = node.get_username()
    sess.sudo(node, f"mkdir -p /opt/e8 /opt/e8/config && chown -R {user} /opt/e8")
    sess.upload_text(node, ifaces_env(sess, role), "/opt/e8/e8_ifaces.env")
    # Belt and braces for files that reached the VM with CRLF from an earlier run.
    sess.sudo(node, "sed -i 's/\\r$//' /opt/e8/e8_ifaces.env /opt/e8/config/fabric.yaml "
                    "2>/dev/null || true")
    sess.upload(node, ROOT.parent / "SCRAM/experiment/config/fabric.yaml",
                "/opt/e8/config/fabric.yaml", sudo=True)
    if role == "victim":
        sess.upload(node, ROOT.parent / "SCRAM/rover/victim.py",
                    "/opt/e8/victim_src/victim.py", sudo=True)
    if role == "scram" and tarball:
        sess.upload(node, tarball, "/opt/e8/scram-app.tgz", sudo=True)

    out, err = sess.run(node, "test -d /opt/e8/harness && "
                               f"git -C /opt/e8/harness pull --ff-only || git clone {REPO_URL} /opt/e8/harness",
                        timeout=300)
    log(f"[{role}] harness repo: {(out or err).strip().splitlines()[-1:]}")


def run_setup(sess: E8Session, role: str, script: str, timeout: int = 1800) -> None:
    log(f"[{role}] running {script} ...")
    out, err = sess.sudo(node=sess.nodes[role],
                         command=f"cd /opt/e8/harness && bash setup/common.sh {role} "
                                 f"&& bash {script}; echo E8_RC=$?",
                         timeout=timeout)
    tail = (out or "").strip().splitlines()[-12:]
    log(f"[{role}] done:\n          " + "\n          ".join(tail))
    if not any(ln.endswith("E8_RC=0") for ln in (out or "").splitlines()):
        raise RuntimeError(f"[{role}] {script} failed: "
                           + " | ".join((err or out or "").strip().splitlines()[-8:]))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--slice", default=cfg()["slice"]["topo_a"])
    ap.add_argument("--roles", default="router,clients,victim,scram")
    ap.add_argument("--skip-tarball", action="store_true",
                    help="reuse the /opt/e8/scram-app.tgz already on scram-vm")
    args = ap.parse_args(argv)

    sess = E8Session(args.slice)
    inv = sess.write_inventory()
    log(f"inventory -> {inv}")

    tarball = None
    if "scram" in args.roles.split(","):
        tdir = Path.home() / "Documents/Code/backup/e8-tarballs"
        if not args.skip_tarball:
            tarball = build_tarball(tdir)
        else:
            # "reuse" only helps if the tgz actually reached the VM; a fresh
            # scram-vm has no /opt/e8/scram-app.tgz, so fall back to the newest
            # locally built tarball rather than leaving /opt/scram empty.
            have, _ = sess.run(sess.nodes["scram"],
                               "test -f /opt/e8/scram-app.tgz && echo HAVE", timeout=60)
            if "HAVE" not in have:
                local = sorted(tdir.glob("scram-app-*.tgz"))
                tarball = Path(local[-1]) if local else build_tarball(tdir)
                log(f"[scram] VM has no tgz; uploading {tarball.name}")

    for role in args.roles.split(","):
        prep_node(sess, role, tarball)
        run_setup(sess, role, ROLE_SCRIPT[role],
                  timeout=3600 if role == "scram" else 1800)
    log("all roles set up")
    return 0


if __name__ == "__main__":
    sys.exit(main())
