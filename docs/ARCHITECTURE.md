# ARCHITECTURE

## Components

| Component | Tech | Responsibility |
|---|---|---|
| `caddy` | Caddy 2 (image built in `frontend/`) | TLS (internal CA), serves the static dashboard, proxies `/api/*` to the backend, security headers, 1 MB request cap |
| `backend` | FastAPI, SQLAlchemy 2 (sync), psycopg 3 | REST API: auth, users, servers/keys, ingest, metrics queries, alerts, overview. Runs `alembic upgrade head` on start |
| `worker` | same image, `python -m app.worker` | Alert evaluation every 15 s; retention (metrics > 14 days, expired sessions) hourly |
| `db` | PostgreSQL 16 | All state. Not published on the host |
| agent | Python, psutil, httpx | Metrics every 30 s; security assessment every 15 min; journal events every cycle; buffers while offline |
| `simulator` | agent image, Compose profile `sim` | Synthetic agents for demos; reaches Caddy as `https://caddy` |
| `eval` | agent image, Compose profile `eval` | Verification and evaluation scripts in `evaluation/`, over verified HTTPS |

The backend is a modular monolith: `app/modules/{auth,users,servers,ingest,metrics,alerts,overview,security}`,
each with its own router; shared pieces live in `app/{db,models,deps,security,audit,config}.py`.

## Data model

- `users` (role admin|viewer, Argon2id hash) · `sessions` (SHA-256 of the cookie token, CSRF token, expiry)
- `servers` (name, is_simulated, key prefix + SHA-256 hash, revoked_at, reported host info, last_seen_at)
- `metric_samples` (wide row: cpu, mem, root disk %, rx/tx B/s, uptime; `collected_at` = agent clock,
  `received_at` = server clock; unique `(server_id, sample_id)`; index `(server_id, collected_at DESC)`)
- `alert_rules` (seeded; metric|heartbeat, threshold, clear threshold, duration, severity)
- `alerts` (fingerprint `rule_key:server_id`; partial unique index on fingerprint where status ≠ resolved)
- `check_results` (Batch 2: one row per check per assessment run; status, reason, summary,
  evidence JSONB ≤ 16 KB, `collected_at`/`received_at`; unique `(server_id, assessment_id, check_id)`)
- `security_events` (Batch 2: kind, occurred_at, source_ip INET, username only for existing
  accounts, user_valid, auth_method, target_user; unique `(server_id, event_id)`)
- `servers.service_allowlist` (JSONB, e.g. `["tcp/22"]`), `alerts.subject` (check id or source IP),
  `alert_rules.quiet_seconds`
- `audit_log` (logins, failed logins without username, user creation, key register/rotate/revoke,
  server delete, alert ack/resolve, allowlist changes)

All timestamps are `timestamptz`; database sessions are forced to UTC.

## Request flows

**Agent ingest** `POST /api/v1/ingest/metrics` with `Authorization: Bearer cgk_<prefix>_<secret>`:
prefix lookup → constant-time hash compare → revoked check → Pydantic validation (`extra=forbid`,
ranges, timezone-aware timestamps, ≤ 200 samples) → drop samples > 120 s in the future or > 24 h old →
`INSERT … ON CONFLICT DO NOTHING` → `last_seen_at = now()` (heartbeat). Response:
`{accepted, duplicates, rejected}`. Server identity comes only from the key.

**Dashboard**: `POST /auth/login` sets the session cookie and returns a CSRF token held in memory by
the SPA; every non-GET request must send `X-CSRF-Token`. Admin-only: register/rotate/revoke/delete
servers, create users, acknowledge/resolve alerts.

**Security ingest** (Batch 2, same key auth and window rules):
`POST /ingest/assessments` stores one assessment (≤ 6 checks, fixed check ids, enumerated statuses
and reasons); for `listening_services` the server computes the status from the reported sockets and
the server's allowlist. `POST /ingest/events` stores up to 500 minimised events; names of
non-existent accounts are discarded and any username not shaped like a Linux account name is
dropped. Both update the heartbeat.

**Security read APIs**: `GET /security/posture`, `GET /servers/{id}/security`,
`PUT /servers/{id}/service-allowlist` (admin; re-evaluates the latest result immediately),
`GET /security/events` (range, server, kind, source IP, paging), `GET /security/events/top-sources`.

**Alert evaluation** (worker, single transaction, `pg_try_advisory_xact_lock`): per server × rule:
FIRE → create alert if no active one for the fingerprint; CLEAR → auto-resolve; HOLD → no change.
Semantics in DECISIONS D-010 (metrics) and D-025/D-026 (security). Fingerprints:
`rule:server` for metric/heartbeat rules, `rule:server:subject` for `check_failed` (subject = check id)
and `ssh_bruteforce` (subject = source IP).

## Agent behaviour
Collect on schedule even when the server is unreachable; buffer up to 120 samples (oldest dropped);
retry with exponential backoff (5 s → 60 s, jitter); 401/403 → retry every 60 s; 400/413/422 → drop
the batch (cannot succeed). TLS verification always on (system CAs or `ca_cert`); plain HTTP only to
loopback. Environment proxies are ignored.

## Agent privilege model (Batch 2)
The agent runs as system user `cloudguard` (no shell, no home) under a hardened systemd unit
(`ProtectSystem=full`, `ProtectHome`, `PrivateTmp`, kernel/cgroup/clock protection, restricted
address families). Read access to the journal comes from the `adm` and `systemd-journal` groups.
Exactly two read-only commands run as root through `/etc/sudoers.d/cloudguard-agent`, with exact
arguments: `/usr/sbin/sshd -T` and `/usr/sbin/ufw status verbose`. The agent code also refuses to
sudo anything else. `NoNewPrivileges` is not set because it would disable sudo (D-024).
Socket listing, file modes, update counts and os-release need no privilege.

## Trust boundaries (summary; full analysis in THREAT_MODEL.md)
- A stolen agent key can only write data for its own server (including fake events or check results);
  rotate/revoke in the dashboard. A compromised agent account can run only the two sudo commands.
- Agent-reported strings (hostname, OS, summaries, evidence) are length-limited, rendered as text by
  React, never used for identity. Source IPs are validated as IP addresses.
- Compromise of a monitored host is out of scope (the agent reports what the host tells it).
- The dashboard is single-origin behind Caddy; no CORS is enabled; CSP blocks inline scripts.
- Secrets: DB password in `.env` (git-ignored); agent keys shown once, stored hashed, never logged.

## Capacity (measured, see EVALUATION.md)
One uvicorn process sustains about 150 ingest requests/s on 2 vCPU. Ten agents at the default rates
need well under 1 request/s. Storage is about 1.6 MiB per agent-day (including 1000 events), or
about 32 MiB per agent at the default retention.
