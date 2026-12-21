"""Historical metric queries, aggregated into time buckets at query time."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, literal, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import current_user, utcnow
from app.models import MetricSample, Server, User

router = APIRouter(tags=["metrics"])

RANGES = {"15m": 900, "1h": 3600, "6h": 21600, "24h": 86400, "7d": 604800}
TARGET_POINTS = 240
_ORIGIN = datetime(2000, 1, 1, tzinfo=UTC)


class MetricPoint(BaseModel):
    t: datetime
    cpu_pct: float
    mem_pct: float
    disk_root_pct: float
    net_rx_bps: float | None
    net_tx_bps: float | None
    samples: int


class MetricSeries(BaseModel):
    server_id: uuid.UUID
    range: str
    bucket_seconds: int
    start: datetime
    end: datetime
    points: list[MetricPoint]


def bucket_seconds_for(range_seconds: int, interval: int) -> int:
    return max(interval, range_seconds // TARGET_POINTS)


@router.get("/servers/{server_id}/metrics", response_model=MetricSeries)
def server_metrics(
    server_id: uuid.UUID,
    range: Literal["15m", "1h", "6h", "24h", "7d"] = "1h",  # noqa: A002
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if db.get(Server, server_id) is None:
        raise HTTPException(status_code=404, detail="Server not found")
    seconds = RANGES[range]
    bucket = bucket_seconds_for(seconds, get_settings().agent_interval_seconds)
    end = utcnow()
    start = end - timedelta(seconds=seconds)

    t = func.date_bin(
        literal(timedelta(seconds=bucket)), MetricSample.collected_at, literal(_ORIGIN)
    ).label("t")
    stmt = (
        select(
            t,
            func.avg(MetricSample.cpu_pct),
            func.avg(MetricSample.mem_pct),
            func.max(MetricSample.disk_root_pct),
            func.avg(MetricSample.net_rx_bps),
            func.avg(MetricSample.net_tx_bps),
            func.count(),
        )
        .where(
            MetricSample.server_id == server_id,
            MetricSample.collected_at >= start,
            MetricSample.collected_at <= end,
        )
        .group_by(t)
        .order_by(t)
    )
    points = [
        MetricPoint(
            t=r[0],
            cpu_pct=round(r[1], 2),
            mem_pct=round(r[2], 2),
            disk_root_pct=round(r[3], 2),
            net_rx_bps=None if r[4] is None else round(r[4], 1),
            net_tx_bps=None if r[5] is None else round(r[5], 1),
            samples=r[6],
        )
        for r in db.execute(stmt).all()
    ]
    return MetricSeries(
        server_id=server_id, range=range, bucket_seconds=bucket, start=start, end=end, points=points
    )
