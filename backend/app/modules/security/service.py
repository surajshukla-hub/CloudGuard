from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import CheckResult


def latest_results(db: Session, server_ids: list | None = None) -> list[CheckResult]:
    """Newest result per (server, check)."""
    stmt = (
        select(CheckResult)
        .order_by(
            CheckResult.server_id,
            CheckResult.check_id,
            CheckResult.collected_at.desc(),
            CheckResult.id.desc(),
        )
        .ext(distinct_on(CheckResult.server_id, CheckResult.check_id))
    )
    if server_ids is not None:
        if not server_ids:
            return []
        stmt = stmt.where(CheckResult.server_id.in_(server_ids))
    return list(db.scalars(stmt))


def is_stale(collected_at: datetime | None, now: datetime) -> bool:
    if collected_at is None:
        return True
    return now - collected_at > timedelta(seconds=get_settings().assessment_stale_seconds)
