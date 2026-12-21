"""Periodic alert evaluation (run by the worker process)."""

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Alert, AlertRule, MetricSample, SecurityEvent, Server
from app.modules.alerts.rules import (
    Decision,
    Point,
    Timing,
    evaluate_bruteforce,
    evaluate_check,
    evaluate_heartbeat,
    evaluate_threshold,
)
from app.modules.security.policy import CHECK_TITLES
from app.modules.security.service import latest_results
from app.modules.servers.service import server_status

log = logging.getLogger("cloudguard.alerts")

ADVISORY_LOCK_KEY = 7_420_001  # arbitrary constant, unique to the evaluator

METRIC_LABELS = {"cpu_pct": "CPU", "mem_pct": "Memory", "disk_root_pct": "Disk (/)"}


@dataclass
class EvalSummary:
    opened: list[str] = field(default_factory=list)
    resolved: list[str] = field(default_factory=list)
    skipped_lock: bool = False


def fingerprint(rule: AlertRule, server: Server) -> str:
    return f"{rule.key}:{server.id}"


def _describe(rule: AlertRule, server: Server, value: float | None, offline_after: int):
    if rule.kind == "heartbeat":
        return (
            f"{server.name} is offline",
            f"No data received from {server.name} for more than {offline_after} seconds.",
        )
    label = METRIC_LABELS.get(rule.metric or "", rule.metric)
    value_txt = f" (latest {value:.1f}%)" if value is not None else ""
    if rule.duration_seconds:
        cond = (
            f"{label} above {rule.threshold:g}% for at least "
            f"{rule.duration_seconds} seconds{value_txt}."
        )
    else:
        cond = f"{label} above {rule.threshold:g}%{value_txt}."
    return f"High {label} on {server.name}", cond


def evaluate_all(db: Session, now: datetime) -> EvalSummary:
    """Evaluate every enabled rule for every server, in one transaction."""
    settings = get_settings()
    timing = Timing(interval_s=settings.agent_interval_seconds)
    summary = EvalSummary()

    # Only one evaluator may run at a time (protects the dedup invariant).
    got_lock = db.execute(
        text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": ADVISORY_LOCK_KEY}
    ).scalar()
    if not got_lock:
        summary.skipped_lock = True
        return summary

    rules = db.scalars(select(AlertRule).where(AlertRule.enabled.is_(True))).all()
    servers = db.scalars(select(Server)).all()
    active = {a.fingerprint: a for a in db.scalars(select(Alert).where(Alert.status != "resolved"))}

    metric_rules = [r for r in rules if r.kind == "metric"]
    lookback = max([r.duration_seconds for r in metric_rules] or [0]) + timing.interval_s * 3
    samples: dict = defaultdict(list)
    if metric_rules:
        rows = db.execute(
            select(
                MetricSample.server_id,
                MetricSample.collected_at,
                MetricSample.cpu_pct,
                MetricSample.mem_pct,
                MetricSample.disk_root_pct,
            ).where(
                MetricSample.collected_at >= now - timedelta(seconds=lookback),
                MetricSample.collected_at <= now,
            )
        ).all()
        for r in rows:
            samples[r.server_id].append(r)

    def resolve(alert: Alert, reason: str) -> None:
        alert.status = "resolved"
        alert.resolved_at = now
        alert.resolution = "auto"
        alert.message = f"{alert.message} Auto-resolved: {reason}."
        summary.resolved.append(alert.fingerprint)

    def apply(rule, server, fp, subject, decision, value, title_message) -> None:
        current = active.get(fp)
        if decision is Decision.FIRE and current is None:
            title, message = title_message()
            db.add(
                Alert(
                    rule_id=rule.id,
                    server_id=server.id,
                    fingerprint=fp,
                    subject=subject,
                    status="open",
                    severity=rule.severity,
                    title=title,
                    message=message,
                    trigger_value=value,
                    opened_at=now,
                )
            )
            active[fp] = True  # type: ignore[assignment]  # guard against double insert
            summary.opened.append(fp)
        elif decision is Decision.CLEAR and isinstance(current, Alert):
            resolve(current, "condition cleared")

    # Batch 2 inputs: latest check results and recent SSH failures per source IP.
    check_rules = [r for r in rules if r.kind == "check"]
    event_rules = [r for r in rules if r.kind == "events"]
    latest_checks: dict = defaultdict(dict)
    if check_rules:
        for r in latest_results(db):
            latest_checks[r.server_id][r.check_id] = r
    failures: dict = defaultdict(dict)  # server_id -> ip -> (count_in_window, last_at)
    for rule in event_rules:
        window, quiet = rule.duration_seconds, rule.quiet_seconds or rule.duration_seconds
        ip = func.host(SecurityEvent.source_ip)
        in_window = func.count().filter(
            SecurityEvent.occurred_at >= now - timedelta(seconds=window)
        )
        rows = db.execute(
            select(SecurityEvent.server_id, ip, in_window, func.max(SecurityEvent.occurred_at))
            .where(
                SecurityEvent.kind == "ssh_failed",
                SecurityEvent.source_ip.is_not(None),
                SecurityEvent.occurred_at >= now - timedelta(seconds=max(window, quiet)),
                SecurityEvent.occurred_at <= now,
            )
            .group_by(SecurityEvent.server_id, ip)
        ).all()
        for sid, addr, n, last in rows:
            failures[sid][addr] = (n, last)

    active_subjects: dict = defaultdict(set)  # (rule_id, server_id) -> subjects
    for a in list(active.values()):
        if isinstance(a, Alert) and a.subject:
            active_subjects[(a.rule_id, a.server_id)].add(a.subject)

    for server in servers:
        if server.revoked_at is not None:
            for a in list(active.values()):
                if isinstance(a, Alert) and a.server_id == server.id and a.status != "resolved":
                    resolve(a, "agent credential revoked")
            continue
        online = server_status(server, now) == "online"

        for rule in rules:
            if rule.kind == "heartbeat":
                decision = evaluate_heartbeat(
                    server.last_seen_at, now, settings.offline_after_seconds
                )
                apply(
                    rule,
                    server,
                    fingerprint(rule, server),
                    None,
                    decision,
                    None,
                    lambda r=rule, s=server: _describe(r, s, None, settings.offline_after_seconds),
                )
            elif rule.kind == "metric" and rule.metric in METRIC_LABELS:
                points = [
                    Point(r.collected_at, getattr(r, rule.metric))
                    for r in samples.get(server.id, [])
                ]
                decision, value = evaluate_threshold(
                    points, now, rule.threshold, rule.clear_threshold, rule.duration_seconds, timing
                )
                apply(
                    rule,
                    server,
                    fingerprint(rule, server),
                    None,
                    decision,
                    value,
                    lambda r=rule, s=server, v=value: _describe(
                        r, s, v, settings.offline_after_seconds
                    ),
                )
            elif rule.kind == "check":
                checks = latest_checks.get(server.id, {})
                for check_id in set(checks) | active_subjects[(rule.id, server.id)]:
                    res = checks.get(check_id)
                    decision = evaluate_check(
                        res.status if res else None,
                        res.collected_at if res else None,
                        now,
                        settings.assessment_stale_seconds,
                    )
                    apply(
                        rule,
                        server,
                        f"{rule.key}:{server.id}:{check_id}",
                        check_id,
                        decision,
                        None,
                        lambda s=server, c=check_id, r=res: (
                            f"Security check failed on {s.name}: {CHECK_TITLES.get(c, c)}",
                            r.summary if r else "Security check failed.",
                        ),
                    )
            elif rule.kind == "events":
                per_ip = failures.get(server.id, {})
                window = rule.duration_seconds
                for addr in set(per_ip) | active_subjects[(rule.id, server.id)]:
                    n, last = per_ip.get(addr, (0, None))
                    decision = evaluate_bruteforce(
                        n, last, now, int(rule.threshold or 5), rule.quiet_seconds or window, online
                    )
                    apply(
                        rule,
                        server,
                        f"{rule.key}:{server.id}:{addr}",
                        addr,
                        decision,
                        float(n),
                        lambda s=server, a=addr, c=n, w=window: (
                            f"SSH brute force against {s.name} from {a}",
                            f"{c} failed SSH logins from {a} within {w // 60} minutes.",
                        ),
                    )

    db.commit()
    if summary.opened or summary.resolved:
        log.info("alerts opened=%d resolved=%d", len(summary.opened), len(summary.resolved))
    return summary
