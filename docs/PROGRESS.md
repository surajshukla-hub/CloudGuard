# PROGRESS

## Milestones
| Batch | Status | Date |
|---|---|---|
| Architecture review | Approved | 2026-12-18 |
| Batch 1 — working application | Conditionally approved (deployed and validated by Suraj) | 2026-12-18 |
| Batch 2 — security functionality | Conditionally approved (deployed and validated by Suraj) | 2026-12-20 |
| Batch 3 — finalisation and evaluation (1.0.0) | Delivered; awaiting final local validation | 2026-12-21 |

## Batch 3 — completed
- [x] Regression: backend 64, agent 71, dashboard 15 tests passing; lint, type check, migrations clean
- [x] Fixes: journal cursor rejection no longer stalls event collection; journal permission
      problems detected and logged once (`--quiet` removed); agent backoff cap 120 s → 60 s (evidence-based)
- [x] `evaluation/`: `e2e_check.py`, `loadtest.py`, `detection.py`, `recovery.py`,
      `storage_growth.py` + `storage.sql`, `agent_overhead.py`; Compose profile `eval`; raw results
- [x] Real-host validation on a real Ubuntu 24.04 userland: `install.sh`, unit verification,
      journald → agent → TLS → alerts, recovery, restart deduplication, `uninstall.sh`
- [x] TLS validated with the real Caddy 2.10.2 and the project Caddyfile (43/43 end-to-end checks)
- [x] CI: end-to-end job; evaluation scripts linted
- [x] Docs: README, ARCHITECTURE, THREAT_MODEL, EVALUATION, DECISIONS (D-033–D-036), ACCEPTANCE,
      CHANGELOG, SECURITY, evaluation README

## Test status (what was actually executed, 2026-12-21, development workspace)
| Item | Status |
|---|---|
| Automated suites (64 / 71 / 15) | Executed, all pass |
| End-to-end through Caddy TLS | Executed, 43/43 |
| Load 1/5/10 simulated agents; detection 12 cases; recovery ×2; storage per agent-day | Executed (simulated agents) |
| Real agent: installer, journald events, brute-force alert, posture, recovery, overhead | Executed on a real Ubuntu 24.04 userland in a container (no systemd PID 1) |
| Docker images / Compose for 1.0.0 on Windows | **Not executed here**: owner's laptop (ACCEPTANCE A–C) |
| systemd sandbox enforced at run time on a VM | **Not executed**: needs a real VM (ACCEPTANCE D3–D4) |
| Windows browser trust of the Caddy CA | **Not executed**: owner's laptop (ACCEPTANCE D1–D2) |
| CI on GitHub | **Not executed**: runs on the first push (ACCEPTANCE E3) |

## Outstanding
1. Final local validation by Suraj (ACCEPTANCE A–E).
2. Optional: real VM run to confirm the systemd sandbox and to measure agent overhead on a VM.
3. Optional future work (not in scope): capability bounding for the agent unit, per-key rate
   limits, audit-log viewer, notifications.

## Next steps
1. Suraj: upgrade to 1.0.0, run ACCEPTANCE A–E, then publish to GitHub.
2. ChatGPT: final review of `docs/EVALUATION.md`, `docs/THREAT_MODEL.md` and `evaluation/*.py`.
