# Changelog

## 1.0.0 — 2026-12-21 (Batch 3: finalisation)
- Evaluation suite in `evaluation/`: end-to-end verification (`e2e_check.py`), load test for
  1/5/10 simulated agents, detection delay and correctness, disconnection/recovery, agent
  overhead, storage snapshot SQL; Compose profile `eval`; raw results and report in
  `docs/EVALUATION.md`.
- Fix: the agent no longer stops reading the journal when its stored cursor is rejected
  ("Failed to seek to cursor"); it restarts from the initial window.
- Fix: journal permission problems are now detected (removed `--quiet`, which hid the warning)
  and logged once instead of every cycle.
- CI: end-to-end job (API + worker + PostgreSQL) running `e2e_check.py`; evaluation scripts linted.
- Docs: threat model, evaluation report, final README, architecture, installation and limitations.

## 0.2.0 — 2026-12-20 (Batch 2: security functionality)
- Ubuntu 24.04 security checks, journal-based SSH/sudo events, brute-force and failed-check
  alerts, security posture and events pages, least-privilege installer, simulator profiles.
- Additive migration `0002`.

## 0.1.0 — 2026-12-18 (Batch 1: working application)
- Metrics agent and simulator, ingestion, heartbeat, alert engine, dashboard, authentication,
  roles, agent keys, Docker Compose with Caddy TLS, CI.
