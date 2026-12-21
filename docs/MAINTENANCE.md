# Maintenance notes

For test results and outstanding validation, see [Release validation](PROGRESS.md).

## Component locations
- Backend: `backend/app/modules/*` (auth, users, servers, ingest, metrics, alerts, overview, security);
  migrations `0001`, `0002`; worker `app/worker.py`; CLI `app/cli.py`.
- Agent: `agent/cloudguard_agent/{collector,client,runner,simulate,cli}.py` and `security/*`;
  packaging in `agent/packaging/`.
- Dashboard: `frontend/src/pages/*`, `components/*`; Caddyfile `frontend/Caddyfile`.
- Evaluation: `evaluation/*.py` (shared client `cgclient.py`), Compose profile `eval`.

## Implementation invariants
- `PRIVILEGED` in `security/host.py` equals the sudoers rule (test-enforced).
- Unknown and stale results never open or resolve alerts; unknown is never displayed as secure.
- No raw log lines, sudo command lines or invalid-user names leave the agent; the server re-checks names.
- Ingestion is idempotent (sample_id; assessment_id + check_id; event_id = uuid5(journal cursor)).
- Evaluation numbers are only ever produced by committed scripts; label the environment of every run.

## Known issues and risks
1. Systemd sandbox enforcement has not been verified on a booted VM. Diagnose service-only
   failures using the journal and unit configuration before changing sandbox directives.
2. A journal started without the boot-time tmpfiles rules is unreadable for the agent; this happened
   in the container test environment, and the agent reports it. On a normally booted Ubuntu this is not expected.
3. The Hyper-V Default Switch address changes after a reboot (update `CLOUDGUARD_EXTRA_SITE` and `server_url`).
4. A heavily skewed agent clock delays brute-force resolution (ingest rejects more than 120 s of future skew).

## Repeating evaluations
Record new measurements separately, with the environment and test conditions identified.
