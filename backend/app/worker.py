"""Background worker: alert evaluation and data retention.

Runs as its own process/container from the same image as the API.
"""

import logging
import signal
import threading
import time
from datetime import timedelta

from sqlalchemy import delete

from app.config import get_settings
from app.db import session_factory
from app.deps import utcnow
from app.models import CheckResult, MetricSample, SecurityEvent, UserSession
from app.modules.alerts.evaluator import evaluate_all

log = logging.getLogger("cloudguard.worker")


def run_retention(db) -> tuple[int, int]:
    """Delete expired data. Returns (metric samples, sessions); also prunes Batch 2 tables."""
    settings = get_settings()
    now = utcnow()
    cutoff = now - timedelta(days=settings.metric_retention_days)
    metrics = db.execute(delete(MetricSample).where(MetricSample.collected_at < cutoff)).rowcount
    sessions = db.execute(delete(UserSession).where(UserSession.expires_at < now)).rowcount
    events = db.execute(
        delete(SecurityEvent).where(
            SecurityEvent.occurred_at < now - timedelta(days=settings.event_retention_days)
        )
    ).rowcount
    checks = db.execute(
        delete(CheckResult).where(
            CheckResult.collected_at < now - timedelta(days=settings.assessment_retention_days)
        )
    ).rowcount
    db.commit()
    if events or checks:
        log.info("retention removed %d security events, %d check results", events, checks)
    return metrics, sessions


def main() -> None:
    settings = get_settings()
    logging.basicConfig(
        level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())

    factory = session_factory()
    next_retention = 0.0
    log.info(
        "worker started: eval every %ss, retention %s days",
        settings.alert_eval_interval_seconds,
        settings.metric_retention_days,
    )
    while not stop.is_set():
        started = time.monotonic()
        try:
            with factory() as db:
                evaluate_all(db, utcnow())
                if started >= next_retention:
                    m, s = run_retention(db)
                    if m or s:
                        log.info("retention removed %d samples, %d sessions", m, s)
                    next_retention = started + settings.retention_interval_seconds
        except Exception:
            log.exception("worker iteration failed; retrying next cycle")
        elapsed = time.monotonic() - started
        stop.wait(max(1.0, settings.alert_eval_interval_seconds - elapsed))
    log.info("worker stopped")


if __name__ == "__main__":
    main()
