import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app import audit
from app.db import get_db
from app.deps import current_user, require_admin, utcnow
from app.models import Alert, Server, User
from app.modules.servers.service import latest_samples, server_status
from app.security import generate_api_key

router = APIRouter(prefix="/servers", tags=["servers"])

NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$"


class ServerCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=NAME_PATTERN)
    description: str | None = Field(default=None, max_length=255)
    is_simulated: bool = False


class LatestMetrics(BaseModel):
    collected_at: datetime
    cpu_pct: float
    mem_pct: float
    disk_root_pct: float
    net_rx_bps: float | None
    net_tx_bps: float | None
    uptime_s: int | None


class ServerOut(BaseModel):
    id: uuid.UUID
    name: str
    description: str | None
    is_simulated: bool
    status: str
    api_key_prefix: str
    api_key_created_at: datetime
    revoked_at: datetime | None
    hostname: str | None
    os_name: str | None
    os_version: str | None
    kernel: str | None
    agent_version: str | None
    last_seen_at: datetime | None
    created_at: datetime
    active_alerts: int = 0
    latest: LatestMetrics | None = None


class ServerWithKey(BaseModel):
    server: ServerOut
    api_key: str = Field(description="Shown once. Store it in the agent configuration.")


def _to_out(server: Server, now: datetime, latest=None, active_alerts: int = 0) -> ServerOut:
    return ServerOut(
        id=server.id,
        name=server.name,
        description=server.description,
        is_simulated=server.is_simulated,
        status=server_status(server, now),
        api_key_prefix=server.api_key_prefix,
        api_key_created_at=server.api_key_created_at,
        revoked_at=server.revoked_at,
        hostname=server.hostname,
        os_name=server.os_name,
        os_version=server.os_version,
        kernel=server.kernel,
        agent_version=server.agent_version,
        last_seen_at=server.last_seen_at,
        created_at=server.created_at,
        active_alerts=active_alerts,
        latest=LatestMetrics.model_validate(latest, from_attributes=True) if latest else None,
    )


def _active_alert_counts(db: Session) -> dict:
    rows = db.execute(
        select(Alert.server_id, func.count())
        .where(Alert.status != "resolved")
        .group_by(Alert.server_id)
    ).all()
    return {sid: n for sid, n in rows}


def _get_or_404(db: Session, server_id: uuid.UUID) -> Server:
    server = db.get(Server, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    return server


@router.get("", response_model=list[ServerOut])
def list_servers(_: User = Depends(current_user), db: Session = Depends(get_db)):
    servers = db.scalars(select(Server).order_by(Server.name)).all()
    latest = latest_samples(db, [s.id for s in servers])
    counts = _active_alert_counts(db)
    now = utcnow()
    return [_to_out(s, now, latest.get(s.id), counts.get(s.id, 0)) for s in servers]


@router.post("", response_model=ServerWithKey, status_code=status.HTTP_201_CREATED)
def register_server(
    body: ServerCreate, admin: User = Depends(require_admin), db: Session = Depends(get_db)
):
    key = generate_api_key()
    server = Server(
        name=body.name,
        description=body.description,
        is_simulated=body.is_simulated,
        api_key_prefix=key.prefix,
        api_key_hash=key.hash,
        api_key_created_at=utcnow(),
    )
    db.add(server)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="A server with this name already exists"
        ) from exc
    audit.record(
        db,
        "server.register",
        actor=admin,
        target_type="server",
        target_id=str(server.id),
        details={"name": server.name, "simulated": server.is_simulated, "key_prefix": key.prefix},
    )
    db.commit()
    db.refresh(server)
    return ServerWithKey(server=_to_out(server, utcnow()), api_key=key.plaintext)


@router.get("/{server_id}", response_model=ServerOut)
def get_server(
    server_id: uuid.UUID, _: User = Depends(current_user), db: Session = Depends(get_db)
):
    server = _get_or_404(db, server_id)
    latest = latest_samples(db, [server.id]).get(server.id)
    return _to_out(server, utcnow(), latest, _active_alert_counts(db).get(server.id, 0))


@router.post("/{server_id}/rotate-key", response_model=ServerWithKey)
def rotate_key(
    server_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
):
    """Issue a new key; the previous key stops working immediately. Also un-revokes."""
    server = _get_or_404(db, server_id)
    key = generate_api_key()
    old_prefix = server.api_key_prefix
    server.api_key_prefix = key.prefix
    server.api_key_hash = key.hash
    server.api_key_created_at = utcnow()
    server.revoked_at = None
    audit.record(
        db,
        "server.rotate_key",
        actor=admin,
        target_type="server",
        target_id=str(server.id),
        details={"old_prefix": old_prefix, "new_prefix": key.prefix},
    )
    db.commit()
    return ServerWithKey(server=_to_out(server, utcnow()), api_key=key.plaintext)


@router.post("/{server_id}/revoke", response_model=ServerOut)
def revoke_key(
    server_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
):
    server = _get_or_404(db, server_id)
    if server.revoked_at is None:
        server.revoked_at = utcnow()
        audit.record(
            db,
            "server.revoke_key",
            actor=admin,
            target_type="server",
            target_id=str(server.id),
            details={"key_prefix": server.api_key_prefix},
        )
        db.commit()
    return _to_out(server, utcnow())


@router.delete("/{server_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_server(
    server_id: uuid.UUID, admin: User = Depends(require_admin), db: Session = Depends(get_db)
):
    server = _get_or_404(db, server_id)
    audit.record(
        db,
        "server.delete",
        actor=admin,
        target_type="server",
        target_id=str(server.id),
        details={"name": server.name},
    )
    db.delete(server)
    db.commit()
