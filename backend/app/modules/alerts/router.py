import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app import audit
from app.config import get_settings
from app.db import get_db
from app.deps import current_user, require_admin, utcnow
from app.models import Alert, AlertRule, User

router = APIRouter(tags=["alerts"])


class AlertOut(BaseModel):
    id: int
    rule_key: str
    subject: str | None
    server_id: uuid.UUID
    server_name: str
    server_is_simulated: bool
    status: str
    severity: str
    title: str
    message: str
    trigger_value: float | None
    opened_at: datetime
    acknowledged_at: datetime | None
    acknowledged_by: str | None
    resolved_at: datetime | None
    resolved_by: str | None
    resolution: str | None


class RuleOut(BaseModel):
    key: str
    name: str
    kind: str
    metric: str | None
    threshold: float | None
    clear_threshold: float | None
    duration_seconds: int
    quiet_seconds: int | None
    severity: str
    enabled: bool


def _username(db: Session, user_id: int | None) -> str | None:
    if user_id is None:
        return None
    u = db.get(User, user_id)
    return u.username if u else None


def _to_out(db: Session, a: Alert) -> AlertOut:
    return AlertOut(
        id=a.id,
        rule_key=a.rule.key,
        subject=a.subject,
        server_id=a.server_id,
        server_name=a.server.name,
        server_is_simulated=a.server.is_simulated,
        status=a.status,
        severity=a.severity,
        title=a.title,
        message=a.message,
        trigger_value=a.trigger_value,
        opened_at=a.opened_at,
        acknowledged_at=a.acknowledged_at,
        acknowledged_by=_username(db, a.acknowledged_by),
        resolved_at=a.resolved_at,
        resolved_by=_username(db, a.resolved_by),
        resolution=a.resolution,
    )


@router.get("/alerts", response_model=list[AlertOut])
def list_alerts(
    status: Literal["active", "resolved", "all"] = "active",
    server_id: uuid.UUID | None = None,
    limit: int = Query(default=200, ge=1, le=1000),
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    stmt = select(Alert).options(joinedload(Alert.rule), joinedload(Alert.server))
    if status == "active":
        stmt = stmt.where(Alert.status != "resolved")
    elif status == "resolved":
        stmt = stmt.where(Alert.status == "resolved")
    if server_id:
        stmt = stmt.where(Alert.server_id == server_id)
    stmt = stmt.order_by(Alert.opened_at.desc()).limit(limit)
    return [_to_out(db, a) for a in db.scalars(stmt).unique()]


def _get_alert(db: Session, alert_id: int) -> Alert:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.post("/alerts/{alert_id}/acknowledge", response_model=AlertOut)
def acknowledge(alert_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    alert = _get_alert(db, alert_id)
    if alert.status != "open":
        raise HTTPException(status_code=409, detail=f"Alert is already {alert.status}")
    alert.status = "acknowledged"
    alert.acknowledged_at = utcnow()
    alert.acknowledged_by = admin.id
    audit.record(db, "alert.acknowledge", actor=admin, target_type="alert", target_id=str(alert.id))
    db.commit()
    return _to_out(db, alert)


@router.post("/alerts/{alert_id}/resolve", response_model=AlertOut)
def resolve(alert_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    """Manual resolution. If the condition is still true the evaluator opens a new alert."""
    alert = _get_alert(db, alert_id)
    if alert.status == "resolved":
        raise HTTPException(status_code=409, detail="Alert is already resolved")
    alert.status = "resolved"
    alert.resolved_at = utcnow()
    alert.resolved_by = admin.id
    alert.resolution = "manual"
    audit.record(db, "alert.resolve", actor=admin, target_type="alert", target_id=str(alert.id))
    db.commit()
    return _to_out(db, alert)


@router.get("/alert-rules", response_model=list[RuleOut])
def list_rules(_: User = Depends(current_user), db: Session = Depends(get_db)):
    offline_after = get_settings().offline_after_seconds
    out = []
    for r in db.scalars(select(AlertRule).order_by(AlertRule.id)):
        item = RuleOut.model_validate(r, from_attributes=True)
        if r.kind == "heartbeat":
            item.duration_seconds = offline_after  # single source of truth: settings
        out.append(item)
    return out
