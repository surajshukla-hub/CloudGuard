"""Agent ingestion. Any authenticated ingest also counts as the agent heartbeat."""

import json
import logging
import re
import uuid
from datetime import timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db
from app.deps import authenticate_agent, utcnow
from app.models import CheckResult, MetricSample, SecurityEvent, Server
from app.modules.security.policy import CHECK_IDS, LISTENING_CHECK, evaluate_listening

router = APIRouter(prefix="/ingest", tags=["ingest"])
log = logging.getLogger("cloudguard.ingest")

SCHEMA_VERSION = 1
_MAX_BPS = 1e12  # 1 TB/s: anything above is a bug or a forged value


class HostInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str | None = Field(default=None, max_length=255)
    os_name: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=64)
    kernel: str | None = Field(default=None, max_length=128)


class Sample(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sample_id: uuid.UUID
    collected_at: AwareDatetime
    cpu_pct: float = Field(ge=0, le=100)
    mem_pct: float = Field(ge=0, le=100)
    disk_root_pct: float = Field(ge=0, le=100)
    net_rx_bps: float | None = Field(default=None, ge=0, le=_MAX_BPS)
    net_tx_bps: float | None = Field(default=None, ge=0, le=_MAX_BPS)
    uptime_s: int | None = Field(default=None, ge=0, le=10**10)


class MetricsBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = Field(ge=1, le=SCHEMA_VERSION)
    agent_version: str = Field(max_length=32)
    host: HostInfo
    samples: list[Sample] = Field(min_length=1, max_length=get_settings().max_batch_samples)


class IngestResult(BaseModel):
    accepted: int
    duplicates: int
    rejected: int


@router.post("/metrics", response_model=IngestResult)
def ingest_metrics(
    batch: MetricsBatch, server: Server = Depends(authenticate_agent), db: Session = Depends(get_db)
):
    settings = get_settings()
    now = utcnow()
    future_limit = now + timedelta(seconds=settings.max_future_skew_seconds)
    past_limit = now - timedelta(hours=settings.max_sample_age_hours)

    rows, rejected = [], 0
    for s in batch.samples:
        # Samples from the future (bad clock) or older than the acceptance window are
        # dropped. Old-but-valid samples are stored for history; the alert evaluator
        # ignores them for current alerts because it only considers fresh samples.
        if s.collected_at > future_limit or s.collected_at < past_limit:
            rejected += 1
            continue
        rows.append({**s.model_dump(), "server_id": server.id, "received_at": now})

    accepted = 0
    if rows:
        stmt = (
            insert(MetricSample)
            .values(rows)
            .on_conflict_do_nothing(constraint="uq_metric_samples_server_sample")
            .returning(MetricSample.id)
        )
        accepted = len(db.execute(stmt).all())

    # Heartbeat + informational host details (never used for identity).
    server.last_seen_at = now
    server.agent_version = batch.agent_version
    for field, value in batch.host.model_dump().items():
        if value is not None:
            setattr(server, field, value)
    db.commit()

    if rejected:
        log.warning("server=%s rejected %d samples outside the time window", server.id, rejected)
    return IngestResult(accepted=accepted, duplicates=len(rows) - accepted, rejected=rejected)


# ---- Batch 2: security assessments and events --------------------------------

CHECK_STATUS = Literal["passed", "warning", "failed", "unknown"]
CHECK_REASON = Literal[
    "permission_denied",
    "unsupported_os",
    "command_failed",
    "not_installed",
    "stale_data",
    "limited_evidence",
    "no_policy",
]
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,30}\$?$")


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    check_id: Literal[CHECK_IDS]  # type: ignore[valid-type]
    check_version: int = Field(ge=1, le=1000)
    status: CHECK_STATUS
    reason: CHECK_REASON | None = None
    summary: str = Field(min_length=1, max_length=500)
    evidence: dict = Field(default_factory=dict)

    @field_validator("evidence")
    @classmethod
    def evidence_size(cls, v: dict) -> dict:
        if len(json.dumps(v, default=str)) > get_settings().max_evidence_bytes:
            raise ValueError("evidence too large")
        return v


class AssessmentBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = Field(ge=1, le=SCHEMA_VERSION)
    agent_version: str = Field(max_length=32)
    assessment_id: uuid.UUID
    collected_at: AwareDatetime
    results: list[CheckIn] = Field(min_length=1, max_length=len(CHECK_IDS))

    @field_validator("results")
    @classmethod
    def unique_checks(cls, v: list[CheckIn]) -> list[CheckIn]:
        if len({r.check_id for r in v}) != len(v):
            raise ValueError("duplicate check_id in one assessment")
        return v


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: uuid.UUID
    occurred_at: AwareDatetime
    kind: Literal["ssh_failed", "ssh_success", "sudo_command", "sudo_failed", "sudo_denied"]
    source_ip: IPvAnyAddress | None = None
    username: str | None = Field(default=None, max_length=64)
    user_valid: bool | None = None
    auth_method: str | None = Field(default=None, max_length=32, pattern=r"^[a-z0-9/_-]+$")
    target_user: str | None = Field(default=None, max_length=64)


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: int = Field(ge=1, le=SCHEMA_VERSION)
    agent_version: str = Field(max_length=32)
    events: list[EventIn] = Field(min_length=1, max_length=get_settings().max_batch_events)


def _safe_username(name: str | None) -> str | None:
    """Second line of defence: keep only values shaped like a Linux account name."""
    if name and USERNAME_RE.match(name):
        return name
    return None


def _in_window(ts, now) -> bool:
    s = get_settings()
    return (
        now - timedelta(hours=s.max_sample_age_hours)
        <= ts
        <= now + timedelta(seconds=s.max_future_skew_seconds)
    )


@router.post("/assessments", response_model=IngestResult)
def ingest_assessment(
    batch: AssessmentBatch,
    server: Server = Depends(authenticate_agent),
    db: Session = Depends(get_db),
):
    now = utcnow()
    server.last_seen_at = now
    server.agent_version = batch.agent_version
    if not _in_window(batch.collected_at, now):
        db.commit()
        return IngestResult(accepted=0, duplicates=0, rejected=len(batch.results))

    rows = []
    for r in batch.results:
        status, reason, summary = r.status, r.reason, r.summary
        if r.check_id == LISTENING_CHECK:
            ev = evaluate_listening(r.evidence, server.service_allowlist)
            status, reason, summary = ev.status, ev.reason, ev.summary
        rows.append(
            {
                "server_id": server.id,
                "assessment_id": batch.assessment_id,
                "check_id": r.check_id,
                "check_version": r.check_version,
                "status": status,
                "reason": reason,
                "summary": summary,
                "evidence": r.evidence,
                "collected_at": batch.collected_at,
                "received_at": now,
            }
        )
    stmt = (
        insert(CheckResult)
        .values(rows)
        .on_conflict_do_nothing(constraint="uq_check_results_run")
        .returning(CheckResult.id)
    )
    accepted = len(db.execute(stmt).all())
    db.commit()
    return IngestResult(accepted=accepted, duplicates=len(rows) - accepted, rejected=0)


@router.post("/events", response_model=IngestResult)
def ingest_events(
    batch: EventBatch, server: Server = Depends(authenticate_agent), db: Session = Depends(get_db)
):
    now = utcnow()
    rows, rejected = [], 0
    for e in batch.events:
        if not _in_window(e.occurred_at, now):
            rejected += 1
            continue
        invalid_user = e.kind == "ssh_failed" and e.user_valid is False
        rows.append(
            {
                "server_id": server.id,
                "event_id": e.event_id,
                "kind": e.kind,
                "occurred_at": e.occurred_at,
                "received_at": now,
                "source_ip": str(e.source_ip) if e.source_ip else None,
                # Attempted names of non-existent accounts are never stored (may be passwords).
                "username": None if invalid_user else _safe_username(e.username),
                "user_valid": e.user_valid,
                "auth_method": e.auth_method,
                "target_user": _safe_username(e.target_user),
            }
        )
    accepted = 0
    if rows:
        stmt = (
            insert(SecurityEvent)
            .values(rows)
            .on_conflict_do_nothing(constraint="uq_security_events_server_event")
            .returning(SecurityEvent.id)
        )
        accepted = len(db.execute(stmt).all())
    server.last_seen_at = now
    server.agent_version = batch.agent_version
    db.commit()
    return IngestResult(accepted=accepted, duplicates=len(rows) - accepted, rejected=rejected)
