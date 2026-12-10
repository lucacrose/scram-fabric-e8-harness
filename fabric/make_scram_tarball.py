"""Build the scram-app tarball: the exact Pass 20 worktree (f78a0a5 + lab delta).

Includes every tracked and untracked file in the SCRAM worktree EXCEPT:
  - .git and tooling caches
  - rover/  (contains the Nokia SR-SIM license file + clab topology; not needed
    by docker compose, and excluded from any transport by the plan's hygiene rule)
  - experiment/, FABRIC/, results, pcap/zip artifacts (thesis-side, not app)

The bytes are taken verbatim from the working tree, which backup_worktree.py
proved restores the Pass 20 stack. Uploaded to scram-vm with fablib
upload_file, never pushed anywhere.
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
import tarfile
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(r"C:/Users/Luca/Documents/Code/Github/SCRAM")

EXCLUDE_TOP = {".git", "rover", "experiment", "FABRIC"}
EXCLUDE_ANY = ("audit_out", "node_modules", "__pycache__", ".pytest_cache", ".venv")


def wanted(rel: str) -> bool:
    if rel.split("/", 1)[0] in EXCLUDE_TOP:
        return False
    if rel.endswith((".pyc", ".zip")):
        return False
    return not any(marker in rel for marker in EXCLUDE_ANY)


def worktree_files() -> list[str]:
    files = set()
    for cmd in (["git", "ls-files"], ["git", "ls-files", "--others", "--exclude-standard"]):
        out = subprocess.run(cmd, cwd=str(REPO), capture_output=True, text=True, check=True)
        files.update(x for x in out.stdout.splitlines() if x.strip())
    return sorted(f for f in files if wanted(f))


def build(dest_dir: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = dest_dir / f"scram-app-{stamp}.tgz"
    flist = worktree_files()
    with tarfile.open(out, "w:gz") as tf:
        for rel in flist:
            p = REPO / rel
            if p.exists():
                tf.add(p, arcname=rel)
    # Evidence chain: the trial manifest claims "deployed == tarball", so every
    # build gets a sha256 sidecar (hash only, no secrets) next to the tgz.
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    out.with_suffix(out.suffix + ".sha256").write_text(
        f"{digest}  {out.name}\n", encoding="utf-8")
    print(f"{len(flist)} files -> {out} ({out.stat().st_size/1e6:.1f} MB) "
          f"sha256={digest}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dest", default=str(Path.home() / "Documents/Code/backup/e8-tarballs"))
    args = ap.parse_args(argv)
    build(Path(args.dest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
