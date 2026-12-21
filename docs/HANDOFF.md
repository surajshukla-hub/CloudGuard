# HANDOFF — current implementation state

_Last updated: 2026-12-21, end of Batch 3 / version 1.0.0 (Claude)._

## State
Feature-complete. All automated suites pass. Evaluation completed in the development workspace,
with raw results in `evaluation/results/workspace/` and the report in `docs/EVALUATION.md`. The 1.0.0
Docker build has not yet been run on the owner's laptop (ACCEPTANCE A–E).

## Where things are
- Backend: `backend/app/modules/*` (auth, users, servers, ingest, metrics, alerts, overview, security);
  migrations `0001`, `0002`; worker `app/worker.py`; CLI `app/cli.py`.
- Agent: `agent/cloudguard_agent/{collector,client,runner,simulate,cli}.py` and `security/*`;
  packaging in `agent/packaging/`.
- Dashboard: `frontend/src/pages/*`, `components/*`; Caddyfile `frontend/Caddyfile`.
- Evaluation: `evaluation/*.py` (shared client `cgclient.py`), Compose profile `eval`.

## Invariants to keep
- `PRIVILEGED` in `security/host.py` equals the sudoers rule (test-enforced).
- Unknown and stale results never open or resolve alerts; unknown is never displayed as secure.
- No raw log lines, sudo command lines or invalid-user names leave the agent; the server re-checks names.
- Ingestion is idempotent (sample_id; assessment_id + check_id; event_id = uuid5(journal cursor)).
- Evaluation numbers are only ever produced by committed scripts; label the environment of every run.

## Known issues and risks
1. The systemd sandbox is not enforced in any tested environment (no systemd PID 1 here). If a check
   fails only under the service, relax `ProtectKernelModules`, `ProtectKernelTunables` and
   `RestrictAddressFamilies` in that order, and record the change.
2. A journal started without the boot-time tmpfiles rules is unreadable for the agent; this happened
   in the workspace, and the agent reports it. On a normally booted Ubuntu this is not expected.
3. The Hyper-V Default Switch address changes after a reboot (update `CLOUDGUARD_EXTRA_SITE` and `server_url`).
4. A heavily skewed agent clock delays brute-force resolution (ingest rejects more than 120 s of future skew).

## If work continues
Measure on the owner's hardware and a real VM, then append the results to EVALUATION.md as new,
separately labelled tables.
