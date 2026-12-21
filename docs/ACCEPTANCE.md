# ACCEPTANCE — final local validation (1.0.0)

One consolidated, lightweight checklist for the Windows 11 laptop (i3, 8 GB, WSL2 3 GB/2 CPU). It
follows the PowerShell steps in the 1.0.0 delivery summary and the README. Mark each item pass or
fail and paste failing output verbatim. Items already validated in Batches 1–2 are only regression
checks here.

## A. Upgrade and regression (required, ~15 min)
| # | Check | Expected |
|---|---|---|
| A1 | `docker compose exec backend alembic current` | `0002 (head)`; existing servers, history and alerts still present |
| A2 | `docker compose ps` | db, backend, worker, caddy running; backend healthy |
| A3 | Backend and agent test containers (README "Running the tests") | 64 and 71 passed |
| A4 | Dashboard test container (optional; largest download) | 15 passed, build OK |

## B. Automated end-to-end verification (required, ~4 min)
| # | Check | Expected |
|---|---|---|
| B1 | `docker compose --profile eval run --rm eval e2e_check.py` with the admin and viewer accounts | `43 checks, 0 failed`; report in `evaluation/results/` |

B1 covers the outstanding Batch 1–2 items automatically: TLS configuration (TLS 1.3, ≤ 1.1
refused, untrusted clients rejected, no plain-HTTP API, headers), viewer RBAC on every admin
action, key rotation and revocation, acknowledgement, manual resolution, security-alert recovery,
unknown and stale assessments, event deduplication, brute force and offline recovery.

## C. Short evaluation on the laptop (recommended, ~15 min, low load)
| # | Check | Expected |
|---|---|---|
| C1 | `… run --rm eval detection.py --label "laptop"` | `Correct: 12/12`; instant rules ≤ ~15 s, sustained ≈ 90–105 s, offline ≈ 90–105 s |
| C2 | `… run --rm eval recovery.py --label "laptop"` | `no_data_lost = True`; offline alert resolves ≤ ~75 s after reconnect |
| C3 | `… run --rm eval loadtest.py --duration 60 --burst 10 --label "laptop"` | 0 errors; record p95 and burst req/s (expect lower than the workspace) |

## D. Browser and real host (manual)
| # | Check | Expected |
|---|---|---|
| D1 | `Invoke-WebRequest -UseBasicParsing https://localhost:8443/api/v1/health` | Status 200 without certificate errors. If not, follow README "Troubleshooting" |
| D2 | Browser at `https://localhost:8443` after a full restart | Padlock without a warning; Overview, Servers, Security, Events and Alerts load |
| D3 | Real Ubuntu 24.04 VM (if available): README "Real Ubuntu 24.04 agent" | Service active; real posture results; SSH failures from Windows raise a brute-force alert |
| D4 | On the VM: `systemd-analyze security cloudguard-agent` and `journalctl -u cloudguard-agent -n 20` | Record the score (5.6 offline in the workspace); no repeated warnings |
| D5 | On the VM: `sudo -u cloudguard sudo -n /usr/sbin/ufw disable` | Refused |

## E. GitHub readiness (required before publishing)
| # | Check | Expected |
|---|---|---|
| E1 | `git status --ignored` after `git add -A` | `.env`, `caddy-root*.crt`, `*.key`, `node_modules`, `dist` are ignored, not staged |
| E2 | `git grep -n "cgk_[0-9a-f]\{10\}_"` | No real agent keys (only test fixtures with obviously fake values) |
| E3 | First push to GitHub | CI workflow green (backend, agent, frontend, e2e, compose) |
