"""Security posture, findings and events (read APIs) plus the service allowlist."""

import uuid
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.config import get_settings
from app.db import get_db
from app.deps import current_user, require_admin, utcnow
from app.models import SecurityEvent, Server, User
from app.modules.security.policy import (
    CHECK_IDS,
    CHECK_TITLES,
    LISTENING_CHECK,
    AllowlistError,
    evaluate_listening,
    normalise_allowlist,
)
from app.modules.security.service import is_stale, latest_results
from app.modules.servers.service import server_status

router = APIRouter(tags=["security"])

RANGES = {"1h": 3600, "24h": 86400, "7d": 604800, "30d": 2592000}


class CheckOut(BaseModel):
    check_id: str
    title: str
    check_version: int
    status: str
    reason: str | None
    summary: str
    evidence: dict
    collected_at: datetime
    received_at: datetime
    stale: bool


class ServerSecurity(BaseModel):
    server_id: uuid.UUID
    assessed_at: datetime | None
    stale: bool
    stale_after_seconds: int
    service_allowlist: list[str] | None
    results: list[CheckOut]


class PostureRow(BaseModel):
    server_id: uuid.UUID
    name: str
    is_simulated: bool
    server_status: str
    assessed_at: datetime | None
    stale: bool
    counts: dict[str, int]
    checks: dict[str, str]  # check_id -> status


class Posture(BaseModel):
    check_ids: list[str]
    check_titles: dict[str, str]
    totals: dict[str, int]
    servers_assessed: int
    servers_stale: int
    servers_never_assessed: int
    rows: list[PostureRow]


def _check_out(r, now) -> CheckOut:
    return CheckOut(
        check_id=r.check_id,
        title=CHECK_TITLES.get(r.check_id, r.check_id),
        check_version=r.check_version,
        status=r.status,
        reason=r.reason,
        summary=r.summary,
        evidence=r.evidence,
        collected_at=r.collected_at,
        received_at=r.received_at,
        stale=is_stale(r.collected_at, now),
    )


@router.get("/security/posture", response_model=Posture)
def posture(_: User = Depends(current_user), db: Session = Depends(get_db)):
    now = utcnow()
    servers = db.scalars(select(Server).order_by(Server.name)).all()
    by_server = defaultdict(list)
    for r in latest_results(db, [s.id for s in servers]):
        by_server[r.server_id].append(r)
    totals = {"passed": 0, "warning": 0, "failed": 0, "unknown": 0}
    rows, assessed, stale_n, never = [], 0, 0, 0
    for s in servers:
        results = by_server.get(s.id, [])
        counts = {"passed": 0, "warning": 0, "failed": 0, "unknown": 0}
        for r in results:
            counts[r.status] += 1
        assessed_at = max((r.collected_at for r in results), default=None)
        stale = is_stale(assessed_at, now) if results else False
        if not results:
            never += 1
        else:
            assessed += 1
            stale_n += stale
            for k, v in counts.items():
                totals[k] += v
        rows.append(
            PostureRow(
                server_id=s.id,
                name=s.name,
                is_simulated=s.is_simulated,
                server_status=server_status(s, now),
                assessed_at=assessed_at,
                stale=stale,
                counts=counts,
                checks={r.check_id: r.status for r in results},
            )
        )
    return Posture(
        check_ids=list(CHECK_IDS),
        check_titles=CHECK_TITLES,
        totals=totals,
        servers_assessed=assessed,
        servers_stale=stale_n,
        servers_never_assessed=never,
        rows=rows,
    )


def _server_or_404(db: Session, server_id: uuid.UUID) -> Server:
    s = db.get(Server, server_id)
    if s is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return s


def _server_security(db: Session, server: Server) -> ServerSecurity:
    now = utcnow()
    results = sorted(
        latest_results(db, [server.id]),
        key=lambda r: CHECK_IDS.index(r.check_id) if r.check_id in CHECK_IDS else 99,
    )
    assessed_at = max((r.collected_at for r in results), default=None)
    return ServerSecurity(
        server_id=server.id,
        assessed_at=assessed_at,
        stale=is_stale(assessed_at, now) if results else False,
        stale_after_seconds=get_settings().assessment_stale_seconds,
        service_allowlist=server.service_allowlist,
        results=[_check_out(r, now) for r in results],
    )


@router.get("/servers/{server_id}/security", response_model=ServerSecurity)
def server_security(
    server_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)
):
    return _server_security(db, _server_or_404(db, server_id))


class AllowlistIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    entries: list[str] | None = Field(
        description="e.g. ['tcp/22', 'tcp/443']; null removes the policy"
    )


@router.put("/servers/{server_id}/service-allowlist", response_model=ServerSecurity)
def set_allowlist(
    server_id: uuid.UUID,
    body: AllowlistIn,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    server = _server_or_404(db, server_id)
    try:
        entries = None if body.entries is None else normalise_allowlist(body.entries)
    except AllowlistError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    old = server.service_allowlist
    server.service_allowlist = entries
    # Re-evaluate the newest listening-services result so the change shows immediately.
    for r in latest_results(db, [server.id]):
        if r.check_id == LISTENING_CHECK:
            ev = evaluate_listening(r.evidence, entries)
            r.status, r.reason, r.summary = ev.status, ev.reason, ev.summary
    audit.record(
        db,
        "server.set_service_allowlist",
        actor=admin,
        target_type="server",
        target_id=str(server.id),
        details={"old": old, "new": entries},
    )
    db.commit()
    return _server_security(db, server)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    server_id: uuid.UUID
    server_name: str
    server_is_simulated: bool
    kind: str
    occurred_at: datetime
    source_ip: str | None
    username: str | None
    user_valid: bool | None
    auth_method: str | None
    target_user: str | None


class EventPage(BaseModel):
    total: int
    range: str
    items: list[EventOut]


class SourceSummary(BaseModel):
    source_ip: str
    failures: int
    servers: int
    last_at: datetime


EventKind = Literal["ssh_failed", "ssh_success", "sudo_command", "sudo_failed", "sudo_denied"]


@router.get("/security/events", response_model=EventPage)
def list_events(
    range: Literal["1h", "24h", "7d", "30d"] = "24h",  # noqa: A002
    server_id: uuid.UUID | None = None,
    kind: EventKind | None = None,
    source_ip: str | None = Query(default=None, max_length=45, pattern=r"^[0-9a-fA-F:.]+$"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    since = utcnow() - timedelta(seconds=RANGES[range])
    conds = [SecurityEvent.occurred_at >= since]
    if server_id:
        conds.append(SecurityEvent.server_id == server_id)
    if kind:
        conds.append(SecurityEvent.kind == kind)
    if source_ip:
        conds.append(func.host(SecurityEvent.source_ip) == source_ip)
    total = db.scalar(select(func.count()).select_from(SecurityEvent).where(*conds)) or 0
    rows = db.execute(
        select(SecurityEvent, Server.name, Server.is_simulated)
        .join(Server, Server.id == SecurityEvent.server_id)
        .where(*conds)
        .order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    items = [
        EventOut(
            id=e.id,
            server_id=e.server_id,
            server_name=name,
            server_is_simulated=sim,
            kind=e.kind,
            occurred_at=e.occurred_at,
            source_ip=str(e.source_ip) if e.source_ip else None,
            username=e.username,
            user_valid=e.user_valid,
            auth_method=e.auth_method,
            target_user=e.target_user,
        )
        for e, name, sim in rows
    ]
    return EventPage(total=total, range=range, items=items)


@router.get("/security/events/top-sources", response_model=list[SourceSummary])
def top_sources(
    range: Literal["1h", "24h", "7d", "30d"] = "24h",  # noqa: A002
    _: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    since = utcnow() - timedelta(seconds=RANGES[range])
    ip = func.host(SecurityEvent.source_ip)
    rows = db.execute(
        select(
            ip,
            func.count(),
            func.count(func.distinct(SecurityEvent.server_id)),
            func.max(SecurityEvent.occurred_at),
        )
        .where(
            SecurityEvent.kind == "ssh_failed",
            SecurityEvent.occurred_at >= since,
            SecurityEvent.source_ip.is_not(None),
        )
        .group_by(ip)
        .order_by(func.count().desc())
        .limit(10)
    ).all()
    return [SourceSummary(source_ip=r[0], failures=r[1], servers=r[2], last_at=r[3]) for r in rows]
