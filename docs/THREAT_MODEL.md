# THREAT MODEL

Scope: a self-hosted CloudGuard deployment (Docker Compose behind Caddy) monitoring a few Linux
servers owned by or authorised for the operator. Method: assets and trust boundaries, then threats
per component (STRIDE categories), each with mitigations and residual risk. Verification refers to
automated tests (T), the end-to-end script `evaluation/e2e_check.py` (E) or manual checks (M).

## Assets
| Asset | Why it matters |
|---|---|
| Dashboard accounts and sessions | Admins can register servers, issue keys, change allowlists, resolve alerts |
| Agent API keys | Let anyone holding one write data for one server |
| Monitoring data | Integrity drives alerts; availability drives detection |
| Authentication events | Personal data (account names, source IPs) |
| Monitored hosts | The agent runs on them with two narrowly granted root commands |
| Caddy CA private key | Signs the TLS certificates that agents and browsers trust |

## Actors
Administrator (trusted), viewer (read-only), monitored host and agent (trusted for its own data
only), network attacker between agent and server, Internet attacker probing SSH on monitored hosts
(the subject of detection), and malicious content in agent-reported fields.

## Trust boundaries
1. Browser ↔ Caddy (HTTPS, session cookie + CSRF token).
2. Agent ↔ Caddy (HTTPS with CA pinning in the agent config, Bearer key).
3. Caddy ↔ backend ↔ PostgreSQL (internal Docker network; the database is not published).
4. Agent process ↔ root on the monitored host (sudoers rule).
5. Log content ↔ agent parser (attacker-controlled SSH usernames end up in the journal).

## Threats and mitigations
| # | Threat (STRIDE) | Mitigation | Verified | Residual risk |
|---|---|---|---|---|
| 1 | Password guessing on the dashboard (S) | Argon2id; 5 failures per IP+username per 5 min → 429; identical errors for unknown users | T | Throttle is in memory and per process; distributed guessing across usernames is only slowed |
| 2 | Session theft via XSS (S, I) | HttpOnly cookie; strict CSP (`script-src 'self'`); React escapes all agent-reported text | T, E | `style-src 'unsafe-inline'` needed by the chart library |
| 3 | Cross-site request forgery (T) | Synchronizer CSRF token on every non-GET request; SameSite=Strict; JSON-only login; no CORS | T, E | — |
| 4 | Viewer escalates privileges (E) | Role checks on the server for every admin action | T, E | — |
| 5 | Agent key leakage (S) | Key shown once, stored as SHA-256, never logged or returned; per-server keys; rotation and revocation take effect immediately; key files 0640 root:cloudguard | T, E | A stolen key can forge data for that one server until it is revoked |
| 6 | Forged or replayed agent data (T) | Key identifies the server, never the payload; strict schemas (`extra=forbid`, ranges); ±time window; idempotent IDs; old data never opens current alerts | T, E | A compromised host can lie about itself (out of scope: the agent reports what the host says) |
| 7 | Eavesdropping or impersonation on the network (I, S) | TLS 1.2+ only (1.0/1.1 refused); agents pin the CA and cannot disable verification; plain HTTP only to loopback | E (TLS 1.3 observed) | The internal CA root must be distributed securely to agents |
| 8 | Log injection through SSH usernames (T, I) | Fixed regex parsers; names kept only if the account exists on the host; the server re-validates the name format; no raw lines stored | T (real OpenSSH/sudo fixtures), E | — |
| 9 | Personal-data over-collection (I) | No raw log lines, no sudo command lines, no names of non-existent accounts; 30-day retention | T, E | Source IPs and real account names are stored (needed for detection); document in a privacy notice |
| 10 | Privilege abuse through the agent (E) | Agent user without shell or home; sudo allows exactly `sshd -T` and `ufw status verbose` with exact arguments (validated with `visudo`); agent code refuses others; hardened systemd unit | T, M (sudo refuses `ufw disable`, extra arguments, other commands) | `NoNewPrivileges` is off so that sudo works; the sudoers rule is the boundary |
| 11 | Insecure "unknown" reported as safe (T) | Unknown and stale results are explicit, never counted as passed, and never resolve alerts | T, E | Operators must still act on unknowns |
| 12 | Alert flooding or suppression (D, T) | Deduplication per rule, server and subject; hysteresis; manually resolved alerts re-open while the condition persists | T, E | A noisy host can still create one alert per failing check |
| 13 | Ingest flooding (D) | 1 MB request cap at Caddy; batch limits (200 samples, 500 events); per-request validation | E (burst load test) | No per-key rate limit; a valid key can load the API (see evaluation) |
| 14 | Database exposure (I) | Not published on the host; password from `.env` (git-ignored); least-privilege containers | M | Single shared DB role for the API and the worker |
| 15 | Missing audit trail (R) | Audit log for logins, failed logins (no username), user creation, key register/rotate/revoke, server delete, allowlist changes and alert actions | T | No audit-log viewer in the UI (SQL only) |
| 16 | CA key compromise (S) | CA stored in the `caddy_data` volume, readable only by root in the container | M | Anyone with Docker access on the deployment host can read it |

## Out of scope
A fully compromised monitored host; a malicious administrator; attacks on Docker Desktop or the
Windows host; denial of service beyond basic limits; supply-chain attacks on pinned dependencies
(pins reduce but do not remove this risk).
