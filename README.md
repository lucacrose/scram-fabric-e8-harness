# scram-fabric-e8-harness

Deployment harness for **Experiment E8** of the SCRAM FlowSpec thesis: repeating
the lab's RTBH-vs-FlowSpec mitigation experiment on the [FABRIC](https://fabric-testbed.net)
testbed with **FRRouting** as the enforcing router, instead of the local
containerlab Nokia SR-SIM.

Companion thesis repo (private pipeline): `esnet-security/SCRAM`, branch
`topic/fern/flowspec-demo`. The SCRAM application itself is **not** mirrored
here: it is shipped to the VMs as a tarball from the workstation, and nothing in
this repo contains secrets, tokens, SSH keys, or proprietary lab files.

## What runs where

| VM (role) | Runs | Setup script |
|---|---|---|
| `scram-vm` | SCRAM Django + GoBGP + translator (Pass 20 stack via `compose.fabric.yml` + ipvlan on the data NIC) | `scram_deploy/setup_scram_vm.sh` |
| `router-vm` | FRR (zebra+bgpd), AS 1234, iBGP to gobgp, FlowSpec -> ipset/iptables PBR | `setup/router.sh` |
| `clients-vm` | probe sources in `ip netns` `attacker`/`innocent` (one shared clock) | `setup/clients.sh` |
| `victim-vm` | E3 victim service (TCP 22 banner, TCP 80 page, UDP 53 echo) | `setup/victim.sh` |

Single source of truth for topology, addressing, flows, and schedule:
`experiment/config/fabric.yaml` in the SCRAM repo. `tests/test_fabric_config.py`
fails if anything here drifts from it.

## Layout

- `fabric/` - fablib automation: `topo.py` (slice lifecycle), `e8lib.py`
  (session/exec helpers), `setup_all.py` (VM setup orchestrator),
  `run_gate_p1.py` (gate evidence), `gen_frr_conf.py` (FRR config renderer),
  `make_scram_tarball.py` (build-time only, workstation), read-only probes.
- `frr/` - `frr.conf.tmpl` rendered by `gen_frr_conf.py`.
- `setup/` - per-role shell setup (`common.sh`, `e8net.sh`, `router.sh`,
  `clients.sh`, `victim.sh`).
- `scram_deploy/` - `compose.fabric.yml` (ipvlan overlay) + `setup_scram_vm.sh`.
- `tests/` - drift + secret-scan test.

## Typical run (workstation, Windows, Python 3.12+)

```bash
pip install fabrictestbed-extension          # FABRIC CLI stack
python fabric/topo.py --topo a --dry-run     # validate before reserving
python fabric/topo.py --topo a               # reserve (16 h lease)
python fabric/setup_all.py                   # set up all four VMs
python fabric/run_gate_p1.py                 # Gate P1 evidence
# ... FRR smoke test, pilots, measurement trials (see thesis plan file) ...
python fabric/topo.py --topo a --destroy
```

Note (Windows): fablib needs `HOME` set and a `tempfile.NamedTemporaryFile`
patch; `e8lib.py` applies both before importing fablib.

## Project policy limits observed

Without `VM.NoLimit*` project tags, FABRIC caps VMs at **2 cores, 10 GB RAM,
10 GB disk**, and only shared NICs (`NIC_Basic`) are allowed - SmartNICs are
rejected by PDP. `topo.py` asserts these before submitting.

`Slice.Multisite` is absent from the auto-granted "Service - FABRIC Ceph"
project, which is where fablib lands by default: Topo-B (scram-vm at UTAH,
router/clients/victim at STAR) validates locally but `create_slice` is rejected
by PDP ("lacking Slice.Multisite tag"). Fix: reserve under a project that holds
the tag - `fabric.yaml::fabric_project_id` pins the project uuid and `e8lib.fab()`
refreshes the credmgr token scoped to it (the orchestrator derives the slice's
project from the id_token claims only).
