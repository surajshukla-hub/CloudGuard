# CloudGuard

Self-hosted, agent-based monitoring and security posture for Linux servers. Python agents push
metrics, security-check results and authentication events over authenticated HTTPS to a
FastAPI backend; a worker evaluates alert rules; a React dashboard shows fleet health, security
findings, events and alerts.

> **Status: 1.0.0, feature-complete portfolio project.** Built in three reviewed batches:
> monitoring and alerting, security functionality, then evaluation and finalisation. See
> [docs/PROGRESS.md](docs/PROGRESS.md) and the measured results in
> [docs/EVALUATION.md](docs/EVALUATION.md).
>
> Developed with AI assistance (ChatGPT as reviewer, Claude as implementation engineer) under
> the direction of the project owner, who tests, approves and is responsible for every change.
> All screenshots show **simulated** agents (addresses from the IETF documentation ranges).

![Security posture](docs/screenshots/security.png)

| Overview | Server security findings |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Findings](docs/screenshots/server-security.png) |
| **Security events** | **Alerts** |
| ![Events](docs/screenshots/events.png) | ![Alerts](docs/screenshots/alerts.png) |

## Features

**Monitoring:** CPU, memory, root disk, network, uptime every 30 s; heartbeat and
offline detection (90 s); history charts from 15 minutes to 7 days; alerts for CPU > 90 % and
memory > 85 % for 2 min, disk > 90 %, offline; deduplication, acknowledgement and resolution.

**Security posture:** six checks on Ubuntu 24.04 LTS every 15 minutes:

| Check | Evidence | Passed / warning / failed |
|---|---|---|
| Host firewall | `ufw status verbose` (via the sudo rule); labelled configuration fallback | active + deny incoming / active + allow / inactive |
| SSH root login | effective config from `sshd -T` (includes `sshd_config.d` drop-ins) | `no` / key-only / `yes` |
| SSH password authentication | `sshd -T` | off / off but PAM keyboard-interactive on / on |
| Exposed listening services | listening sockets (no root needed), judged **by the server** against a per-server allowlist | all allowlisted / no allowlist yet / unexpected service |
| Sensitive file permissions | mode, owner and group of passwd, group, shadow, gshadow, sudoers, sshd_config, SSH host keys | – / – / any violation |
| Security updates | `apt-check` (or `apt-get -s upgrade`), package-list age, reboot flag | none pending / lists older than 48 h or reboot needed / pending |

Missing permissions, unsupported systems and command errors are **unknown** with a reason. Unknown
is never shown or treated as secure. An assessment older than 45 minutes is marked **stale** and
neither opens nor resolves alerts.

**Authentication events:** failed and successful SSH logins and sudo activity from the
systemd journal. Brute-force detection runs on the server: **5 or more failed SSH logins from one
source IP within 5 minutes** opens a critical alert, which resolves after 15 quiet minutes while
the agent is online. A failed check opens one warning per check.

**Privacy by design:** agents never send raw log lines or sudo command lines. A name typed for a
**non-existent account** (often a mistyped password) is never sent or stored. Account names are
sent only if the account exists on the host, and the server rejects anything not shaped like a
Linux account name. Events and assessments are deleted after 30 days (configurable).

**Security of the platform:** Argon2id passwords, server-side sessions in
`HttpOnly; Secure; SameSite=Strict` cookies, CSRF tokens, login throttling, admin/viewer roles
enforced server-side, revocable per-server agent keys stored hashed, idempotent and time-window-validated
ingestion, HTTPS everywhere (Caddy internal CA), no default credentials, and no way to switch off
TLS verification. The agent runs as an unprivileged user; exactly two read-only commands are
allowed through sudo.

**Evaluated:** reproducible scripts for end-to-end verification (43 checks through TLS),
latency and throughput with 1/5/10 simulated agents, detection delay and correctness (12
controlled cases), outage recovery, storage growth and real-agent overhead. Raw results are in
`evaluation/results/`.

| Measured (2 vCPU workspace, Caddy TLS + 1 uvicorn process + PostgreSQL 16) | Result |
|---|---|
| Ingest latency, 10 agents, realistic load | p95 18.6 ms, 0 errors |
| Ingest throughput ceiling | ≈ 150 requests/s (one API process) |
| Detection: instant rules / sustained rules / offline | 3.4 s / 93.5 s / 93.4 s |
| Detection correctness (6 positive, 6 negative cases) | 12 / 12 |
| 150 s network outage | 0 samples lost; offline alert resolved 19 s after reconnect |
| Storage | ≈ 1.6 MiB per agent-day; ≈ 32 MiB per agent at default retention |
| Real agent overhead | see [EVALUATION §5](docs/EVALUATION.md#5-agent-overhead--real-host) |

## Architecture

```
 Ubuntu 24.04 host                           Docker Compose (laptop)
 cloudguard-agent (user "cloudguard")        caddy :8443 ─┬─ /api ─▶ backend (FastAPI) ─┐
  ├ metrics every 30 s     ──HTTPS + key──▶               └─ /    ─▶ dashboard (static)  ├─ postgres
  ├ 6 checks every 15 min                    worker: alert rules every 15 s, retention ──┘
  └ journal: sshd/sudo     sudo: only `sshd -T`, `ufw status verbose`
 simulator (Compose profile "sim"): synthetic metrics, posture and attacks, flagged as simulated
```

Details: [architecture](docs/ARCHITECTURE.md) · [threat model](docs/THREAT_MODEL.md) ·
[evaluation](docs/EVALUATION.md) · [decisions](docs/DECISIONS.md) ·
[final validation checklist](docs/ACCEPTANCE.md) · [changelog](CHANGELOG.md)

---

## Upgrading an existing installation (Windows PowerShell)

Your database volume, `.env`, users, servers, keys, metrics and alerts are kept. Database changes
are additive (migration `0002` came with Batch 2; 1.0.0 adds none). Docker volumes belong to the Compose project name
(`cloudguard`), not to the folder, so they survive the code update.

```powershell
Set-Location "$env:USERPROFILE\Projects\cloudguard"

# 1. Back up the database (recommended)
docker compose exec db pg_dump -U cloudguard -d cloudguard -Fc -f /tmp/cloudguard-backup.dump
docker compose cp db:/tmp/cloudguard-backup.dump "$env:USERPROFILE\Projects\cloudguard-backup.dump"

# 2. Stop the containers. Do NOT add -v (that would delete the database volume).
docker compose down

# 3. Unpack the new version over the existing folder (.env, .git and caddy-root.crt are not in the ZIP)
Set-Location "$env:USERPROFILE\Projects"
Expand-Archive -Path "$env:USERPROFILE\Downloads\cloudguard-final.zip" -DestinationPath . -Force
Set-Location .\cloudguard

# 4. Rebuild and start; the backend runs the migration before serving
docker compose up -d --build
docker compose ps                                        # wait for backend "healthy"
docker compose exec backend alembic current              # must show: 0002 (head)
docker compose logs backend | Select-String "Running upgrade"
```

Rolling back is possible with the backup:
`docker compose cp "$env:USERPROFILE\Projects\cloudguard-backup.dump" db:/tmp/r.dump` then
`docker compose exec db pg_restore -U cloudguard -d cloudguard --clean /tmp/r.dump` (with the
previous code).

## Fresh installation (Windows PowerShell)

Prerequisite: Docker Desktop with the WSL2 backend. The stack uses about 400 MB of RAM and fits a
3 GB WSL2 limit.

```powershell
Expand-Archive -Path "$env:USERPROFILE\Downloads\cloudguard-final.zip" -DestinationPath "$env:USERPROFILE\Projects"
Set-Location "$env:USERPROFILE\Projects\cloudguard"
Copy-Item .env.example .env
$bytes = New-Object byte[] 24
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$pg = [Convert]::ToBase64String($bytes) -replace '[+/=]', ''
(Get-Content .env) -replace '^POSTGRES_PASSWORD=$', "POSTGRES_PASSWORD=$pg" | Set-Content .env -Encoding ascii

docker compose up -d --build
docker compose exec backend python -m app.cli create-user --username admin --role admin

docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .\caddy-root.crt
Import-Certificate -FilePath .\caddy-root.crt -CertStoreLocation Cert:\CurrentUser\Root
Start-Process "https://localhost:8443"
```

## Demo with simulated agents

Register a server in the dashboard (**Servers › Register server**, tick **Simulated agent**) and copy
its key. Then:

```powershell
$env:CLOUDGUARD_API_KEY = Read-Host "Paste the agent key"
$env:CLOUDGUARD_INTERVAL = 10                 # faster demo (5-30 s)
docker compose --profile sim run --rm simulator simulate --security weak --events bruteforce
```

| Option | Values |
|---|---|
| `--scenario` | `normal`, `cpu-spike`, `memory-pressure`, `disk-full`, `all-high` (metrics) |
| `--security` | `hardened` (default), `mixed` (includes warning and unknown), `weak` (failures), `off` |
| `--events` | `normal` (default), `quiet`, `bruteforce` (3 failures per cycle from `203.0.113.50`) |

An assessment is sent at start-up and every 15 minutes (`$env:CLOUDGUARD_ASSESSMENT_INTERVAL = 60`
for faster demos). Stop with Ctrl+C. Restart with another `--security` profile to see checks change
and alerts resolve.

## Real Ubuntu 24.04 agent

Use any Ubuntu Server 24.04 VM you already have (Hyper-V, VirtualBox or VMware); 1 GB RAM and
1 vCPU are enough. Enable **OpenSSH server** during installation.

**1. On the VM:** find the address at which the VM reaches Windows, and its own address:

```bash
ip route | awk '/default/ {print "Windows host (gateway):", $3}'
hostname -I
```

For VirtualBox NAT the gateway is `10.0.2.2`. For a Hyper-V Default Switch it is the Windows
`vEthernet (Default Switch)` address, which can change after a reboot.

**2. On Windows:** let Caddy issue a certificate for that address, then restart Caddy:

```powershell
# replace 10.0.2.2 with the gateway shown on the VM
(Get-Content .env) -replace '^CLOUDGUARD_EXTRA_SITE=.*$', 'CLOUDGUARD_EXTRA_SITE=https://10.0.2.2' | Set-Content .env -Encoding ascii
docker compose up -d caddy
```

In the dashboard, register a server (do **not** tick Simulated) and copy the key. Then copy the agent
and the CA certificate to the VM (Windows 11 includes `scp`):

```powershell
scp -r .\agent .\caddy-root.crt youruser@VM_ADDRESS:~/
```

**3. On the VM:** install (the key is asked for in a hidden prompt):

```bash
cd ~/agent/packaging
sudo bash ./install.sh --server-url https://10.0.2.2:8443 --ca-cert ~/caddy-root.crt
journalctl -u cloudguard-agent -f        # Ctrl+C to leave
```

The installer creates the system user `cloudguard` (no shell, no home), adds it to `adm` and
`systemd-journal` (journal read access), installs the agent into `/opt/cloudguard-agent/venv`,
writes `/etc/cloudguard` (`0750`; key and config `0640` readable by root and the agent only), installs
the sudoers rule after validating it with `visudo -cf`, and starts the hardened systemd unit.
`sudo bash ./uninstall.sh` removes everything. (`bash` is used because Windows drops the executable bit when unzipping.)

**4. Generate real events** from Windows: run `ssh nosuchuser@VM_ADDRESS` and type wrong
passwords until at least five have failed (each connection allows three attempts). Within about
a minute (the agent's 30 s cycle plus the 15 s evaluation) a **critical brute-force alert** for
your Windows address appears. The event list shows "invalid user (name withheld)".

## Running the tests

```powershell
$pg = (Select-String -Path .env -Pattern '^POSTGRES_PASSWORD=(.*)$').Matches[0].Groups[1].Value
docker compose exec db createdb -U cloudguard cloudguard_test   # once; "already exists" is fine

# Backend: 64 tests against real PostgreSQL (wipes only cloudguard_test)
docker run --rm --network cloudguard_default -v "${PWD}\backend:/src" -w /src `
  -e CLOUDGUARD_TEST_DATABASE_URL="postgresql+psycopg://cloudguard:$pg@db:5432/cloudguard_test" `
  python:3.13-slim sh -c "pip install -q -e '.[dev]' && ruff check . && pytest"

# Agent: 71 tests
docker run --rm -v "${PWD}\agent:/src" -w /src python:3.13-slim `
  sh -c "pip install -q -e '.[dev]' && ruff check . && pytest"

# Dashboard: type check, 15 tests, production build
docker run --rm -v "${PWD}\frontend:/src" -v /src/node_modules -w /src node:22-alpine `
  sh -c "npm ci --no-audit --no-fund && npm run typecheck && npm test && npm run build"
```

CI runs the same suites, plus `evaluation/e2e_check.py` against a live API, worker and PostgreSQL, on
every push (`.github/workflows/ci.yml`).

## Verification and evaluation

```powershell
docker compose --profile eval run --rm eval e2e_check.py      # 43 checks incl. TLS, RBAC, alerts (~4 min)
docker compose --profile eval run --rm eval detection.py      # detection delay and correctness (~4.5 min)
docker compose --profile eval run --rm eval recovery.py       # outage and recovery (~4 min)
docker compose --profile eval run --rm eval loadtest.py --duration 60 --burst 10   # light load test
```

Details, laptop-friendly options and the agent-overhead procedure: [evaluation/README.md](evaluation/README.md).

## Troubleshooting: browser does not trust https://localhost:8443

```powershell
# 1. Is the certificate you imported the one Caddy uses now? Both thumbprints must match.
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt .\caddy-root-now.crt
(Get-PfxCertificate .\caddy-root-now.crt).Thumbprint
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like "*Caddy Local Authority*" | Format-List Subject, Thumbprint

# 2. If they differ (the caddy_data volume was recreated), remove the old one and import the new one
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like "*Caddy Local Authority*" | Remove-Item
Import-Certificate -FilePath .\caddy-root-now.crt -CertStoreLocation Cert:\CurrentUser\Root

# 3. Test with Windows' own trust store (no browser involved)
Invoke-WebRequest -UseBasicParsing https://localhost:8443/api/v1/health | Select-Object StatusCode, Content
```

Then fully restart the browser: close every window, or visit `edge://restart` / `chrome://restart`.
Use `https://localhost:8443` exactly (the certificate is not valid for `127.0.0.1`). Firefox uses its own
store: Settings › Privacy & Security › Certificates › View Certificates › Authorities › Import.

## Known limitations
- Evaluated in a single 2-vCPU environment, once per experiment. The real-host run used a real
  Ubuntu 24.04 userland in a container (systemd not PID 1), so the unit's sandbox was verified
  statically. See [EVALUATION.md § Limitations](docs/EVALUATION.md#limitations).
- Security checks and the installer support Ubuntu 24.04 LTS only. The firewall check covers ufw
  (raw nftables is reported as unknown). Sudo is the only privilege-escalation source; `su` and
  `pkexec` are not collected.
- On SSH servers that only accept keys, probes that never attempt authentication are not counted
  towards brute force.
- One API process, an in-memory login throttle, no per-key rate limiting, and no audit-log viewer.
  Email and SMS notifications are out of scope.
- The agent's systemd capability bounding set is not restricted (exposure score 5.6), because sudo'd
  root checks run inside the same bounds.

## Development without Docker

```bash
cd backend && pip install -e ".[dev]"
export CLOUDGUARD_DATABASE_URL=postgresql+psycopg://cloudguard:...@localhost:5432/cloudguard
export CLOUDGUARD_COOKIE_SECURE=false      # plain-HTTP dev only
alembic upgrade head && uvicorn app.main:app --reload       # API docs: /api/docs
python -m app.worker                                        # second terminal
cd frontend && npm ci && npm run dev                        # http://localhost:5173 (proxies /api)
```

## Repository layout

| Path | Contents |
|---|---|
| `backend/` | FastAPI app (`app/modules/*`), Alembic migrations `0001`–`0002`, worker, CLI, tests |
| `agent/` | `cloudguard-agent` (metrics, `security/` checks + journal reader, simulator), tests |
| `agent/packaging/` | `install.sh`, `uninstall.sh`, sudoers rule, hardened systemd unit, example config |
| `frontend/` | React + TypeScript + Tailwind + Recharts dashboard, Caddyfile |
| `docs/` | Spec, architecture, threat model, evaluation report, decisions, progress, handoff, checklist, screenshots |
| `evaluation/` | Verification and evaluation scripts, `storage.sql`, raw results (`results/workspace/`) |

## License

MIT, see [LICENSE](LICENSE).
