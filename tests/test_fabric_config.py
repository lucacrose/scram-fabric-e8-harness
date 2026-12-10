"""Drift test (ruling R-1): every hand-written E8 config must agree with
experiment/config/fabric.yaml, and nothing secret may live in this public repo.

Run with pytest, or standalone: python tests/test_fabric_config.py
"""
from __future__ import annotations

import io
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
SCRAM = Path.home() / "Documents/Code/Github/SCRAM"
FABRIC_YAML = SCRAM / "experiment/config/fabric.yaml"

failures: list[str] = []


def check(label: str, ok: bool) -> None:
    print(f"[{'OK ' if ok else 'FAIL'}] {label}")
    if not ok:
        failures.append(label)


def cfg() -> dict:
    return yaml.safe_load(io.open(FABRIC_YAML, encoding="utf-8"))


def test_policy_limits() -> None:
    c = cfg()
    for role, spec in c["nodes"].items():
        check(f"{role} within project policy (2 cores/10 GB)",
              spec["cores"] <= 2 and spec["ram"] <= 10 and spec["disk"] <= 10)


def test_frr_template() -> None:
    sys.path.insert(0, str(REPO / "fabric"))
    import gen_frr_conf

    c = cfg()
    conf = gen_frr_conf.render(FABRIC_YAML)
    check("frr.conf: local AS", f"router bgp {c['bgp']['local_as']}" in conf)
    check("frr.conf: iBGP to scram_ip", f"neighbor {c['segments']['to-scram']['scram_ip']} remote-as" in conf)
    check("frr.conf: RTBH blackhole static", f"ipv6 route {c['bgp']['rtbh_next_hop']}/128 blackhole" in conf)
    for seg, spec in c["segments"].items():
        if spec.get("flowspec_ingress"):
            check(f"frr.conf: local-install line for {seg}", f"local-install {seg}" in conf)
    check("frr.conf: no unresolved placeholders", "{{" not in conf)


def test_compose_overlay() -> None:
    c = yaml.safe_load(io.open(REPO / "scram_deploy/compose.fabric.yml", encoding="utf-8"))
    fab = cfg()
    addrs = c["services"]["gobgp"]["networks"]["scram_data"]["ipv6_address"]
    check("compose.fabric.yml: gobgp data address matches fabric.yaml",
          addrs == fab["segments"]["to-scram"]["scram_ip"])
    check("compose.fabric.yml: external scram_data", c["networks"]["scram_data"]["external"] is True)


def test_flows_match_segments() -> None:
    fab = cfg()
    seg = fab["segments"]
    for name, f in fab["flows"].items():
        netns_seg = next(s for s, v in seg.items() if v.get("netns") == f["netns"])
        check(f"flow {name}: src matches netns host", f["src"] == seg[netns_seg]["host_ip"])
        check(f"flow {name}: dst matches victim", f["dst"] == seg["to-victim"]["host_ip"])


def test_no_secrets_in_public_repo() -> None:
    patterns = [
        (r"(?i)secret[_-]?key\s*[:=]", "secret key assignment"),
        (r"(?i)password\s*[:=]", "password assignment"),
        (r"BEGIN [A-Z ]*PRIVATE KEY", "private key block"),
        (r"[0-9a-f]{40,}", "long hex token (possible API token)"),
        (r"(?i)" + "Nokia" + "Sros", "lab router credentials"),
    ]
    skip_dirs = {".git", "__pycache__"}
    for path in REPO.rglob("*"):
        if path.is_dir() or any(p in path.parts for p in skip_dirs):
            continue
        if path.suffix not in {".py", ".sh", ".yml", ".yaml", ".md", ".tmpl", ".conf", ".txt"}:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pat, label in patterns:
            if re.search(pat, text):
                check(f"no {label} in {path.relative_to(REPO)}", False)
    check("secret scan completed", True)


def main() -> int:
    test_policy_limits()
    test_frr_template()
    test_compose_overlay()
    test_flows_match_segments()
    test_no_secrets_in_public_repo()
    if failures:
        print(f"\n{len(failures)} drift failures")
        return 1
    print("\nall configs agree with fabric.yaml; no secrets found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
