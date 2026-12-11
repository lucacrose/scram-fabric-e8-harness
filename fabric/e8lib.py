"""Shared helpers for the E8 FABRIC harness: config, fablib session, remote exec.

Design note for harness parity: the local E0-E7 harness runs everything through
`experiment/harness/env.py::docker_exec(role, argv)`. `E8Session.exec_role()` here
is the FABRIC twin of that call: same role names, same argv-as-list convention, same
(stdout, stderr) return, so a trial driver can be pointed at either transport.
"""
from __future__ import annotations

import io
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# --- Windows compatibility, must run before fablib is imported -----------------
# fablib's constants.py reads os.environ['HOME'] (absent on Windows) and its SSH
# paths use tempfile.NamedTemporaryFile(delete=True), which cannot be reopened on
# Windows. Same patch as FABRIC/notebook.ipynb.
os.environ.setdefault("HOME", str(Path.home()))
_original_ntf = tempfile.NamedTemporaryFile


def _windows_safe_ntf(*args, **kwargs):
    if kwargs.get("delete", True):
        kwargs.setdefault("delete_on_close", False)
    return _original_ntf(*args, **kwargs)


tempfile.NamedTemporaryFile = _windows_safe_ntf

# Any stream that shows VM output gets replace-on-unencodable: a cp1252 console
# must never kill a live slice run mid-flight.
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(errors="replace")
    except (AttributeError, OSError):
        pass

import yaml  # noqa: E402

HARNESS_DIR = Path(__file__).resolve().parent
REPO_DIR = Path(os.environ.get("SCRAM_REPO", r"C:/Users/Luca/Documents/Code/Github/SCRAM"))
EXP_DIR = REPO_DIR / "experiment"
CONFIG_DIR = EXP_DIR / "config"
FABRIC_RC = os.environ.get("FABRIC_RC", str(Path.home() / "work/fabric_config/fabric_rc"))


def cfg() -> dict:
    with io.open(CONFIG_DIR / "fabric.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def local_secrets() -> dict:
    """config/local.yaml is gitignored and holds the SCRAM API token. Never
    printed, never uploaded to the public repo."""
    p = CONFIG_DIR / "local.yaml"
    if not p.exists():
        return {}
    with io.open(p, encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("secrets", {}) or {}


def fab():
    from fabrictestbed_extensions.fablib.fablib import FablibManager

    # project_id scopes the credmgr token refresh to one FABRIC project; the
    # orchestrator derives the slice's project from the id_token claims, so
    # this is the only way to pick it (see fabric.yaml note).
    pid = cfg().get("fabric_project_id")
    kwargs = {"project_id": pid} if pid else {}
    return FablibManager(fabric_rc=FABRIC_RC, log_level="WARNING", **kwargs)


def utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


_CTRL = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\r")


def log(msg: str) -> None:
    # VM output can carry ANSI progress garbage and codepoints the Windows
    # console (cp1252) cannot encode; never let logging kill a live slice run.
    msg = _CTRL.sub("", str(msg))
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(f"[{utc()}] " + msg.encode(enc, "replace").decode(enc), flush=True)


class E8Session:
    """A live slice plus its role -> node map, with docker_exec-shaped remote exec."""

    def __init__(self, slice_name: str, refresh: bool = True):
        self.slice_name = slice_name
        self.fablib = fab()
        # fablib 2.0.9 has no Slice.refresh(); get_slice() always re-reads state.
        self.slice = self.fablib.get_slice(slice_name)
        self.cfg = cfg()
        self.nodes: dict[str, object] = {}
        for role, spec in self.cfg["nodes"].items():
            node = self.slice.get_node(spec["fablib"])
            if node is None:
                raise LookupError(f"node {spec['fablib']!r} (role {role!r}) not in slice {slice_name}")
            self.nodes[role] = node

    # --- remote execution ---------------------------------------------------
    def exec_role(self, role: str, argv: list[str], input: str | None = None,
                  timeout: float = 180) -> tuple[str, str]:
        """FABRIC twin of harness/env.py::docker_exec(role, argv)."""
        return self.exec_node(self.nodes[role], argv, input=input, timeout=timeout)

    def exec_node(self, node, argv: list[str], input: str | None = None,
                  timeout: float = 180) -> tuple[str, str]:
        cmd = " ".join(shlex.quote(a) for a in argv)
        return self.run(node, cmd, input=input, timeout=timeout)

    def run(self, node, command: str, input: str | None = None,
            timeout: float = 180, check: bool = False) -> tuple[str, str]:
        if input is not None:
            # fablib 2.0.9 Node.execute() has no input= kwarg; feed stdin inline.
            command = f"printf %s {shlex.quote(input)} | {command}"
        # fablib 2.0.9 wraps the string as `timeout N <command>`: only the FIRST
        # command of the string is exec'd by timeout, so builtins (`cd`) and the
        # rest of a chain silently never run. Always hand timeout one real shell.
        command = f"bash -c {shlex.quote(command)}"
        # fablib 2.0.9 signature: execute(command, ..., quiet, read_timeout,
        # timeout, display) - no verbose/director/input kwargs.
        stdout, stderr = node.execute(command, quiet=True, display=False,
                                      timeout=int(timeout),
                                      read_timeout=max(10, int(timeout)))
        if check and stderr and "stderr" in (stderr or "").lower():
            pass  # node.execute folds errors into stderr; callers decide
        return stdout or "", stderr or ""

    def sudo(self, node, command: str, **kw) -> tuple[str, str]:
        return self.run(node, f"sudo -n bash -c {shlex.quote(command)}", **kw)

    def sudo_argv(self, node, argv: list[str], **kw) -> tuple[str, str]:
        return self.sudo(node, " ".join(shlex.quote(a) for a in argv), **kw)

    def upload(self, node, local: Path | str, remote: str, sudo: bool = False) -> None:
        local = Path(local)
        if not local.exists():
            raise FileNotFoundError(str(local))
        target = remote
        if sudo:
            target = f"/tmp/_e8_{local.name}"
        node.upload_file(str(local), target)
        if sudo:
            self.sudo(node, f"mkdir -p {shlex.quote(os.path.dirname(remote))} && "
                            f"mv -f {shlex.quote(target)} {shlex.quote(remote)}")

    def upload_text(self, node, text: str, remote: str, mode: str = "0644") -> None:
        # newline="\n": on Windows the default text mode would write CRLF, and a
        # sourced .env file with \r dies ("command not found") on the VM.
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         encoding="utf-8", newline="\n") as tf:
            tf.write(text)
            tmp = Path(tf.name)
        try:
            self.upload(node, tmp, remote, sudo=True)
        finally:
            tmp.unlink(missing_ok=True)
        self.sudo(node, f"chmod {mode} {shlex.quote(remote)}")

    def download(self, node, remote: str, local: Path | str) -> Path:
        local = Path(local)
        local.parent.mkdir(parents=True, exist_ok=True)
        # fablib 2.0.9: download_file(local_file_path, remote_file_path)
        node.download_file(local_file_path=str(local), remote_file_path=remote)
        return local

    # --- inventory ----------------------------------------------------------
    def inventory(self) -> dict:
        out = {
            "utc": utc(),
            "slice": self.slice_name,
            "slice_id": self.slice.get_slice_id(),
            "state": self.slice.get_state(),
            "lease_end": self.slice.get_lease_end(),
            "roles": {},
        }
        for role, node in self.nodes.items():
            ifs = []
            for i in node.get_interfaces():
                ifs.append({
                    "name": i.get_name(),
                    "os_name": i.get_device_name(),
                    "component": i.get_component().get_model(),
                    "network": (i.get_network().get_name() if i.get_network() else None),
                    "mac": i.get_mac(),
                    "site": i.get_site(),
                    "vguid": i.get_reservation_id(),
                })
            out["roles"][role] = {
                "fablib": node.get_name(),
                "site": node.get_site(),
                "host": node.get_host(),
                "mgmt_ip": node.get_management_ip(),
                "username": node.get_username(),
                "image": node.get_image(),
                "cores": node.get_cores(),
                "ram": node.get_ram(),
                "disk": node.get_disk(),
                "interfaces": ifs,
            }
        return out

    def write_inventory(self, dest: Path | None = None) -> Path:
        dest = dest or (EXP_DIR / "results/raw/e8" / f"inventory_{self.slice_name}.json")
        inv = self.inventory()
        dest.parent.mkdir(parents=True, exist_ok=True)
        with io.open(dest, "w", encoding="utf-8") as f:
            json.dump(inv, f, indent=2, sort_keys=True)
        return dest


def local_git(*args: str, cwd: Path = REPO_DIR) -> str:
    r = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


if __name__ == "__main__":
    sess = E8Session(sys.argv[1] if len(sys.argv) > 1 else cfg()["slice"]["topo_a"])
    p = sess.write_inventory()
    print(json.dumps(sess.inventory(), indent=2, sort_keys=True)[:4000])
    print(f"inventory -> {p}")
