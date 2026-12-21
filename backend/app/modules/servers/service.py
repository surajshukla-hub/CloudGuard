from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import MetricSample, Server


def server_status(server: Server, now: datetime) -> str:
    """online | offline | pending (never reported) | revoked. Uses the server clock only."""
    if server.revoked_at is not None:
        return "revoked"
    if server.last_seen_at is None:
        return "pending"
    limit = timedelta(seconds=get_settings().offline_after_seconds)
    return "online" if now - server.last_seen_at <= limit else "offline"


def latest_samples(db: Session, server_ids: list) -> dict:
    """Most recent sample per server (DISTINCT ON keeps this a single indexed query)."""
    if not server_ids:
        return {}
    stmt = (
        select(MetricSample)
        .where(MetricSample.server_id.in_(server_ids))
        .order_by(MetricSample.server_id, MetricSample.collected_at.desc())
        .ext(distinct_on(MetricSample.server_id))
    )
    return {s.server_id: s for s in db.scalars(stmt)}
