# DECISIONS — technical decision log

Status: **A** = approved by the team, **I** = implementation default chosen by Claude within the
approved architecture (open to review, not an architecture change).

| ID | Decision | Status |
|---|---|---|
| D-001 | Modular monolith FastAPI backend + separate worker process from the same image | A |
| D-002 | Synchronous SQLAlchemy 2 with psycopg 3; PostgreSQL 16; Alembic migrations | A |
| D-003 | Wide `metric_samples` table, query-time bucketing (`date_bin`), retention 14 days (configurable) | A |
| D-004 | Dashboard auth: Argon2id; opaque session token in `HttpOnly; Secure; SameSite=Strict` cookie, stored as SHA-256; 12 h expiry | A |
| D-005 | CSRF: synchroniser token per session, required in `X-CSRF-Token` on every non-GET request. Login is protected by SameSite + JSON-only body + no CORS | A/I |
| D-006 | Agent keys `cgk_<10-hex prefix>_<32-byte secret>`; SHA-256 hash (high-entropy secret, slow hash unnecessary); prefix lookup + constant-time compare; rotate = new key, old one invalid immediately | A |
| D-007 | Versioned API `/api/v1`; payload `schema_version`; `extra=forbid` everywhere | A |
| D-008 | Idempotent metric ingest: agent-generated `sample_id` UUID, unique `(server_id, sample_id)`, `ON CONFLICT DO NOTHING` | A |
| D-009 | Heartbeat = server receive time of any authenticated ingest; offline after 90 s; never-reported servers are "pending", not offline | A |
| D-010 | Rule semantics (server clock `now`, agent `collected_at`). Samples in the future are ignored. **Freshness:** newest sample ≤ 2.5 intervals (75 s) old, otherwise HOLD. **Sustained rules:** samples in `[now − duration − interval, now]`; need ≥ ceil(duration/interval) samples, no gap > 1.5 intervals, span + interval ≥ duration, and every sample > threshold → FIRE. **Instant rules** (disk): newest fresh sample > threshold. **Clear:** newest fresh sample < clear threshold (hysteresis 5 points). Otherwise HOLD. Late/replayed history is outside the window and cannot open alerts | A (safeguards) / I (exact numbers) |
| D-011 | Dedup via fingerprint `rule_key:server_id` + partial unique index on active alerts; advisory lock keeps one evaluator. Ack does not stop auto-resolve. Manual resolve while the condition persists re-opens a new alert on the next cycle | A |
| D-012 | Agent buffer in memory only (120 samples); lost on agent restart | A (deferred on-disk buffer) |
| D-013 | Ingest window: reject samples > 120 s in the future or > 24 h old (counted as `rejected`) | I |
| D-014 | Caddy internal CA for HTTPS; site names `localhost` and `caddy` (+ optional `CLOUDGUARD_EXTRA_SITE`); host port 8443; no HSTS on localhost | A/I |
| D-015 | Simulator runs in Compose (`--profile sim`) and verifies TLS against Caddy's root CA; runs as root inside a read-only, capability-free container only because Caddy's CA directory is root-only (0700) | I |
| D-016 | Login throttle: 5 failures per (client IP, username) per 5 min, in-process memory (single API process). Failed-login audit entries store no username | I |
| D-017 | First admin created via CLI (`python -m app.cli create-user`), password read with `getpass` (never argv); minimum 12 characters; no default credentials | A |
| D-018 | Dashboard polls every 10–15 s; no WebSockets; no TanStack Query (small `usePolling` hook) | I |
| D-019 | Ubuntu 24.04 LTS is the initial supported distribution; virtualisation for the real agent VM chosen from Suraj's existing setup (Hyper-V or VirtualBox/Multipass) | A |
| D-020 | Dashboard colours: reference data-viz palette (series blue/orange); status colours always paired with icon + text | I |
| D-021 | Python 3.13 images; dependencies pinned to the versions tested (see `pyproject.toml`, `package-lock.json`) | I |
| D-022 | Metric alert timing assumes the configured agent interval (`CLOUDGUARD_AGENT_INTERVAL_SECONDS`, 30 s). Agents may report faster (5–30 s) | I |

| D-023 | Security checks run on the agent, except `listening_services`: the agent reports sockets, the **server** decides against a per-server allowlist (policy lives centrally; a policy change re-evaluates the latest result immediately) | I |
| D-024 | Agent privilege: system user `cloudguard` + groups `adm`, `systemd-journal`; sudo only for `/usr/sbin/sshd -T` and `/usr/sbin/ufw status verbose` (exact arguments, enforced in sudoers and in agent code). `NoNewPrivileges` removed because it blocks sudo; `ProtectSystem=full` instead of `strict` so the sudo'd tools can use `/run` (lock files) | A (design) / I (unit details) |
| D-025 | Failed-check rule: fresh `failed` → alert (one per check); fresh `passed`/`warning` → auto-resolve; `unknown` or stale (> 45 min) → no change | I |
| D-026 | Brute-force rule: per (server, source IP), ≥ 5 `ssh_failed` with `occurred_at` in the last 5 min; resolves when fewer than 5 remain in the window **and** no failure for 15 min **and** the agent is online. Each failed authentication attempt counts (OpenSSH logs one line per attempt); per-connection lines ("Invalid user", "Connection closed … [preauth]") are not counted to avoid double counting | I |
| D-027 | Event minimisation: never send raw lines or sudo command lines; drop the attempted name for non-existent accounts (agent) and anything not shaped like a Linux account name (server); send names only for accounts that exist on the host. Source IP kept (needed for detection). Agent ignores its own sudo calls | A (safeguard) / I (rules) |
| D-028 | Journal only (journald), no `/var/log/auth.log` fallback: Ubuntu 24.04 always has journald. Read with `journalctl --output=json --after-cursor`; first run reads the last hour; cursor committed only after the server accepts the events; event id = uuid5(cursor) so re-reads deduplicate | I |
| D-029 | Assessment every 15 min plus at start-up; only the newest undelivered assessment is buffered; events buffered up to 2000 | I |
| D-030 | Retention: events and check results 30 days (configurable), metrics 14 days | I |
| D-031 | Simulator: `--security hardened/mixed/weak/off`, `--events quiet/normal/bruteforce`; evidence carries `"simulated": true`; addresses from IETF documentation ranges only | I |
| D-032 | Firewall check falls back to configuration files when the live status is unreadable, reported as at most `warning (limited_evidence)`, never `passed` | I |

| D-033 | Agent backoff cap lowered from 120 s to 60 s after the recovery experiment showed a recovered agent could stay "offline" for up to 2 min (backlog delivered 35 s → 15 s, offline resolved 48 s → 19 s) | I (evidence: EVALUATION §3) |
| D-034 | Journal reader resets a cursor that journalctl rejects, and no longer uses `--quiet` so permission problems are detected; state changes are logged once | I (bug fix) |
| D-035 | Evaluation uses only the public API through Caddy (TLS verified), with temporary simulated servers; a Compose profile `eval` runs the scripts in a locked-down container | I |
| D-036 | Version 1.0.0 for the final batch; the systemd capability bounding set is left unrestricted (it would also bound the sudo'd root checks and could not be tested without systemd as PID 1) | I |

## Deviations from the original proposal
- Batch 2: the event kinds are `ssh_failed`, `ssh_success`, `sudo_command`, `sudo_failed`,
  `sudo_denied` ("relevant privilege escalation events" = sudo; `su`/`pkexec` not collected).
- None in scope (Batch 1). "Repeated authentication failures" moves from agent collection to a server-side
  rule (approved in the review). Settings page reduced to the Servers page plus CLI user management
  for Batch 1.
