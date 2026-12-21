# Evaluation and verification scripts

All scripts use only the public HTTP API, verify TLS against Caddy's CA, create temporary
**simulated** servers (`e2e-*`, `eval-*`) and delete them when finished. They prompt for the admin
password, or read it from `CG_ADMIN_USER` / `CG_ADMIN_PASSWORD`.
`e2e_check.py` optionally prompts for a viewer account too. Reports are written to
`evaluation/results/`.

| Script | Measures | Runtime | Load on the laptop |
|---|---|---|---|
| `e2e_check.py` | Functional verification: TLS, headers, auth, CSRF, RBAC, keys, dedup, privacy, unknown/stale, alert lifecycle, brute force, offline | ~4 min (`--skip-offline`: ~2 min) | very low |
| `detection.py` | Detection delay and correctness for 6 positive and 6 negative cases | ~4.5 min | very low |
| `recovery.py` | Agent outage: buffering, replay, offline detection and recovery | ~4 min | very low |
| `loadtest.py` | Latency and throughput for 1/5/10 simulated agents | ~8 min (default) | **high during burst phases**; use `--burst 0 --duration 60` on a small laptop |
| `storage_growth.py` + `storage.sql` | Bytes per agent-day | ~1 min | low |
| `agent_overhead.py` | CPU/RSS of a real agent (run on the VM) | configurable | none on the laptop |

## Running in Docker (Windows PowerShell, from the repository root)

```powershell
docker compose --profile eval build eval
docker compose --profile eval run --rm eval e2e_check.py
docker compose --profile eval run --rm eval detection.py --label "laptop i3, Docker Desktop"
docker compose --profile eval run --rm eval recovery.py --label "laptop i3, Docker Desktop"
docker compose --profile eval run --rm eval loadtest.py --duration 60 --burst 10 --label "laptop i3"
```

To re-summarise a raw load CSV: `loadtest.py --summarise results/<file>-load-raw.csv`.

## Agent overhead on the Ubuntu VM

```bash
scp evaluation/agent_overhead.py youruser@VM:~/            # from Windows
PID=$(systemctl show -p MainPID --value cloudguard-agent)  # on the VM
sudo /opt/cloudguard-agent/venv/bin/python ~/agent_overhead.py --pid $PID --duration 960 --out ~/results
```

## Results in this repository
`results/workspace/` holds the raw outputs behind `docs/EVALUATION.md`. They were produced in the
development workspace (2 vCPU Linux container, Caddy + uvicorn + PostgreSQL 16 without Docker), not
on the project owner's laptop. Write new runs to a separate folder with `--out results/<name>`, and
never mix the two environments in one table.
