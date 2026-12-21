# EVALUATION

A small, reproducible technical evaluation of CloudGuard 1.0.0. Every figure below comes from a
committed script in `evaluation/`, and the raw outputs are in `evaluation/results/workspace/`.
Results distinguish simulated agents from the real agent and identify the test environment:

| Label | Meaning |
|---|---|
| **Simulated** | Synthetic agents (`evaluation/*.py`) using the real ingest API; data flagged as simulated |
| **Real host** | The real agent on a real Ubuntu 24.04 userland, reading real sshd/sudo logs from journald |
| **Not executed** | Could not be run in the available environment; see "Limitations" |

## Environment (all measurements in this report)
- Test environment: Linux container on Ubuntu 24.04, **2 vCPU, 8 GB RAM**, no Docker and no
  systemd as PID 1.
- Stack, mirroring the Compose deployment: Caddy 2.10.2 using the project `Caddyfile` (TLS with its
  internal CA) → uvicorn (one process) running the backend → PostgreSQL 16, plus the alert worker
  (evaluation every 15 s). The load generator ran on the same machine.
- Results are specific to this environment; see `evaluation/README.md` for reproduction steps.

## 1. API latency and throughput — Simulated
Script: `loadtest.py` · raw: `20261221T095421Z-load-raw.csv` · summary: `…-load-summary.{md,json}`

The **steady** phase ran each agent at a 10 s interval, three times the default rate: one metrics
batch every cycle, an events batch every third cycle, and one assessment at start, for 120 s. In
the **burst** phase every agent sent single-sample batches back to back for 20 s.

| Agents | Phase | Endpoint | Requests | Errors | p50 ms | p95 ms | p99 ms |
|---|---|---|---|---|---|---|---|
| 1 | steady | metrics | 12 | 0 | 14.9 | 21.4 | 21.9 |
| 5 | steady | metrics | 60 | 0 | 13.6 | 18.0 | 20.5 |
| 10 | steady | metrics | 120 | 0 | 13.5 | 18.6 | 23.8 |
| 10 | steady | events | 40 | 0 | 9.8 | 14.3 | 16.1 |
| 10 | steady | assessments (all at once) | 10 | 0 | 89.0 | 106.4 | 107.1 |
| 1 | burst | metrics | 3025 | 0 | 6.0 | 10.4 | 13.1 |
| 5 | burst | metrics | 3059 | 0 | 31.3 | 49.6 | 59.9 |
| 10 | burst | metrics | 2974 | 0 | 64.8 | 101.8 | 121.5 |

| Agents | Burst throughput | API process CPU (mean / max, % of one core) | API RSS max |
|---|---|---|---|
| 1 | 151 req/s | 9.5 / 74.0 | 89 MB |
| 5 | 153 req/s | 11.9 / 88.0 | 91 MB |
| 10 | 149 req/s | 11.3 / 82.9 | 93 MB |

**Findings**
- No errors at any tier. At realistic load, latency does not depend on the number of agents
  (metrics p95 18–21 ms).
- Throughput levels off at about 150 ingest requests per second whatever the concurrency. The
  single API process is then close to one full core, and extra clients only queue (p95 rises from
  10 ms to 102 ms). This ceiling belongs to the deployment (one uvicorn process, 2 vCPU shared with
  Caddy, PostgreSQL and the load generator), not to an agent limit.
- 10 agents at the default 30 s interval need about 0.33 metrics requests per second, plus
  occasional events and assessments. That leaves more than two orders of magnitude of headroom
  over the measured ceiling.
- The steady assessment row measures 10 assessments arriving at the same instant: the worst case
  for 10 agents starting together.

## 2. Detection delay and correctness — Simulated
Script: `detection.py` · result: `20261221T100115Z-detection.{md,json}` · agent interval 10 s,
240 s observation, 12 cases in parallel, each on its own server

| Case | Expected | Observed | Correct | Delay (s) |
|---|---|---|---|---|
| CPU 95 % sustained | cpu_high | cpu_high | yes | 93.5 |
| Memory 92 % sustained | mem_high | mem_high | yes | 93.5 |
| Disk 95 % | disk_high | disk_high | yes | 3.4 |
| 5 SSH failures from one IP | ssh_bruteforce | ssh_bruteforce | yes | 3.4 |
| Failed security check | check_failed | check_failed | yes | 3.4 |
| Agent goes silent | server_offline | server_offline | yes | 93.4 |
| CPU spike of 3 samples, then normal | no alert | no alert | yes | – |
| 4 SSH failures | no alert | no alert | yes | – |
| 20 high samples from 1 h ago, delivered late | no alert | no alert | yes | – |
| Unknown check (permission denied) | no alert | no alert | yes | – |
| Failed check collected 2 h ago (stale) | no alert | no alert | yes | – |
| Disk 89 % (just under the threshold) | no alert | no alert | yes | – |

**12 of 12 correct; 0 false positives and 0 false negatives** in this controlled set.

The delays match the rule design:
- Instantaneous rules fire within one evaluation cycle (≤ 15 s; 3.4 s here).
- Sustained rules need about 90 s of fresh, gap-free samples before firing, as the coverage rule
  requires (D-010).
- Offline detection is 90 s plus up to one cycle.

This is a single run; the delay of instantaneous rules varies between 0 and 15 s with the worker's
phase.

## 3. Disconnection and recovery — Simulated
Script: `recovery.py`, which runs the real agent delivery code (`Runner`: buffer, backoff, replay)
behind a transport that drops every request for 150 s (agent interval 5 s).

| Measure | Run 1: backoff cap 120 s | Run 2: backoff cap 60 s (shipped) |
|---|---|---|
| Samples buffered during the outage | 31 | 31 |
| Samples lost (buffer overflow) | 0 | 0 |
| Samples stored / samples collected | 49 / 49 | 49 / 49 |
| Offline alert opened after disconnect | 93.6 s | 94.5 s |
| Backlog delivered after reconnect | 35.0 s | 15.0 s |
| Offline alert resolved after reconnect | 48.2 s | 19.1 s |

**Findings**
- No data was lost: buffered samples were replayed with their original timestamps.
- Run 1 showed that a 120 s backoff cap could keep a recovered agent "offline" for up to 2 minutes.
  The cap was lowered to 60 s (D-033). Worst-case recovery is now one backoff period (≤ 60 s) plus
  one evaluation cycle (≤ 15 s).
- Each run is n = 1 with random jitter, so the bound matters more than the individual values.

## 4. Storage growth — Simulated
Script: `storage_growth.py` ingests exactly one agent-day at default rates. Snapshots:
`storage-day-before.txt`, `storage-day-after.txt` (`storage.sql`; total table size including
indexes).

| Data | Rows per agent-day | Bytes per row | Per agent-day |
|---|---|---|---|
| Metric samples (30 s) | 2880 | 341 | 0.94 MiB |
| Check results (6 checks every 15 min) | 576 | 484 | 0.27 MiB |
| Security events (assumed 1000/day) | 1000 | 393 | 0.38 MiB |

With the default retention (metrics 14 days, events and check results 30 days), steady-state
storage is about **32 MiB per agent**, or **≈ 323 MiB for 10 agents**. Event volume dominates for
Internet-facing SSH servers, so scale the event row linearly; the retention days are configurable.

## 5. Agent overhead — Real host
Script: `agent_overhead.py` · raw: `…-agent-overhead-raw.csv` · summary: `…-agent-overhead.json`

The real agent (1.0.0) was installed with `install.sh` and ran as the unprivileged `cloudguard`
user with the default settings: metrics every 30 s, journal events every cycle, and a full security
assessment every 900 s. It was measured for **960 s**, a window that includes one complete
assessment (`sshd -T` and `ufw status` via sudo, `apt-check`, file stats, socket listing).

| Measure | Value |
|---|---|
| Average CPU, including finished child processes (`apt-check`, sudo'd checks) | **0.67 % of one core** |
| Highest 5-second sample of the agent process itself | 0.6 % |
| Resident memory (mean / max) | **32.9 MB / 32.9 MB** |
| Samples | 192 (every 5 s) |

The overhead is negligible for a monitoring agent. Most of the CPU time goes to the periodic
assessment (mainly the package-update check), not to the 30-second loop. The host was a 2-vCPU
container rather than a VM; on a 1-vCPU VM the same absolute CPU time is a larger share of the machine.

## 6. Functional end-to-end verification — Simulated data through real TLS
Script: `e2e_check.py` · reports `20261221T094550Z-e2e.md` (through Caddy TLS: **43 / 43 passed**)
and `20261221T094118Z-e2e.md` (plain HTTP development target: 32 passed, 2 TLS-only checks
skipped).

Areas covered:
- **TLS:** TLS 1.3 negotiated, TLS ≤ 1.1 refused, untrusted clients rejected, no API on port 80.
- **Headers:** CSP, frame and sniffing protections, no Server banner, no-store on the API.
- **Auth and CSRF:** cookie flags, CSRF enforcement.
- **RBAC:** viewer gets 403 for register, rotate, revoke, allowlist, delete, acknowledge and user
  management.
- **Key lifecycle:** rotation, revocation, forged and malformed keys.
- **Ingestion:** idempotent ingestion and event deduplication, privacy minimisation, rejection of
  unknown fields.
- **Assessments:** unknown and stale handling.
- **Alert lifecycle:** failed check opens an alert, which is acknowledged, then auto-resolves when
  the check passes; brute-force threshold (4 vs 5 failures) and deduplication; manual resolve
  followed by a re-open while the attack continues; offline detection and recovery.

The GitHub workflow includes the same script over plain HTTP, subject to successful prerequisite jobs.

## 7. Real-host validation — Real host
On the Ubuntu 24.04 container userland (OpenSSH 9.6p1, sudo 1.9.15p5, systemd-journald 255
started by hand because systemd is not PID 1):

| Step | Result |
|---|---|
| `install.sh` (only `systemctl` stubbed) | Completed. User `cloudguard` (nologin, no home) in `adm` + `systemd-journal`; `/etc/cloudguard` 0750; key and config 0640 root:cloudguard; key unreadable by other users |
| Sudoers | `visudo` accepted; `sudo -l` lists only `sshd -T` and `ufw status verbose`; other commands and arguments refused |
| Unit file | `systemd-analyze verify` exit 0; offline `systemd-analyze security` exposure **5.6 (MEDIUM)**, mostly from the unrestricted capability bounding set (see limitations) |
| Journal access | First run: agent reported `permission_denied` once (journald started without the boot-time tmpfiles ACLs); after `systemd-tmpfiles --create` it logged "journal readable again" and continued |
| Real activity | 6 failed and 1 successful SSH login plus 1 sudo command → **8 events**; invalid names ("Summer2024!", "admin", "oracle") withheld; agent's own sudo calls excluded; no command line stored |
| Detection | Critical `ssh_bruteforce` alert for 127.0.0.1 ("6 failed SSH logins … within 5 minutes") |
| Posture | Real results: firewall failed (ufw inactive), root login warning (`without-password`), password authentication failed, file permissions passed (9 files), 111 security updates pending, exposed services warning (no allowlist) |
| Recovery | `ufw enable`, then agent restart: firewall passed (live source), and its alert auto-resolved |
| Restart deduplication | Agent restart re-read the journal from its committed cursor: still 8 events, no duplicates |
| `uninstall.sh` | See the end of section 8 |

## 8. Automated test suites (development test environment)
| Suite | Tests | Result |
|---|---|---|
| Backend (real PostgreSQL 16) | 64 | passed |
| Agent | 71 | passed |
| Dashboard (Vitest) + type check + build | 15 | passed |
| CI end-to-end job | `e2e_check.py` against API + worker + PostgreSQL | configured; initial GitHub run skipped after backend failure |

`uninstall.sh` (real host, only `systemctl` stubbed) removed the `cloudguard` user,
`/etc/cloudguard` (including the key), `/opt/cloudguard-agent`, `/var/lib/cloudguard`, the sudoers
rule and the unit file.

## Limitations
- **Single, small environment.** One 2-vCPU container with the load generator on the same host.
  Each experiment ran once (n = 1), so there are no confidence intervals. Results show behaviour
  and order of magnitude, not production capacity.
- **Real host is a container, not a VM.** systemd is not PID 1, so the unit's sandbox directives
  were verified statically (`systemd-analyze verify/security`) but not enforced at run time.
  journald was started by hand. A run on a real Ubuntu 24.04 VM is still required (ACCEPTANCE §D).
- **Not covered by these measurements:** Windows Compose deployment and browser trust of the
  Caddy CA for 1.0.0, VM networking, and performance on other hardware. The initial GitHub
  Actions run passed agent, frontend and Compose jobs, but backend pytest failed and E2E was skipped.
- Detection correctness covers 12 designed cases; it does not measure accuracy on real attack traffic.
- Throughput used single-sample batches (the worst case per request); real agents batch backlogs
  of up to 100 samples.

## Windows 11 Local Acceptance Validation

Date: 21 December 2026

Environment:
- Intel Core i3-1005G1
- 8 GB RAM
- Docker Desktop with WSL2
- WSL2 limited to 3 GB RAM and 2 logical processors

Results:
- Final Docker deployment: PASS
- Database migration 0002: PASS
- 43 distinct end-to-end checks: PASS across two complementary runs
- Failed checks: 0
- Viewer access restrictions: PASS
- Windows HTTPS health endpoint: HTTP 200
- Offline detection: 106 seconds
- Offline alert recovery: 14 seconds

Deployment hardening:
- Dashboard port restricted to localhost.
- Simulator and evaluation containers receive only the public CA certificate.

The full performance benchmark results remain separately labelled as development-workspace measurements.
The systemd sandbox on a separate Ubuntu VM remains unverified.
Sustained resource alerts use sampled coverage rather than guaranteeing a continuous 120-second threshold.

