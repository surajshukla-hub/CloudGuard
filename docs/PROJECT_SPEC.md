# Project scope

CloudGuard is a self-hosted, agent-based Linux infrastructure security and monitoring platform,
designed for small deployments and technical evaluation rather than as a replacement for
full-scale monitoring or SIEM platforms. See [technical decisions](DECISIONS.md).

## Monitoring and platform features
- Repository structure, Docker Compose, database schema and migrations.
- Dashboard authentication (Argon2id, server-side sessions, CSRF) with admin/viewer roles.
- Server registration and per-server agent credentials (issue, rotate, revoke).
- Python monitoring agent (CPU, RAM, root disk, network throughput, uptime, host/OS info).
- Simulated agent mode, clearly distinguished from real data.
- Idempotent metrics ingestion, storage and configurable retention (default 14 days).
- Heartbeat and offline detection (90 s).
- Overview, Servers, Server detail (historical charts) and Alerts pages.
- Alert rules: CPU > 90 % for 2 min, memory > 85 % for 2 min, disk > 90 %, offline > 90 s;
  deduplication, acknowledgement, resolution.
- Initial automated tests, CI, README and technical documentation.

## Security features
- Ubuntu 24.04 LTS security checks (firewall, effective SSH root login and password authentication,
  listening services against a per-server allowlist, sensitive file permissions, security updates);
  results are passed / warning / failed / unknown with reason, evidence and timestamps. Unknown is
  never treated as secure. Assessments older than 45 min are stale and do not change alerts.
- Authentication events from the systemd journal (SSH failures/successes, sudo commands, sudo
  failures/denials), minimised; 30-day retention.
- Server-side brute-force rule (≥ 5 failures per source IP in 5 min; auto-resolve after 15 quiet
  minutes while the agent is online) and failed-check alerts, in the existing alert lifecycle.
- Security posture page, per-server findings, Events page with filters; least-privilege installer;
  audit records; simulator extended with labelled synthetic posture and attacks.
- Backward compatible: 0.1.0 agents and data keep working; additive migration only.

## Verification and evaluation
- Integration testing and fixes; reproducible evaluation (API latency/throughput, agent overhead,
  detection delay, detection correctness, disconnection/recovery, storage growth) with 1 real agent
  and 1/5/10 simulated agents; deployment docs; diagrams; final README and screenshots.

## Constraints
- Free/open-source tools; Docker Compose deployment; Ubuntu 24.04 agents.
- Excluded: AI detection, exploitation, automated remediation, Kubernetes, paid cloud, Windows
  agents, email/SMS notifications, full SIEM, mobile apps, Redis/Kafka/microservices.
- Monitor only systems owned by or authorised for monitoring.
- Evaluation results must identify test environments and simulated data.
