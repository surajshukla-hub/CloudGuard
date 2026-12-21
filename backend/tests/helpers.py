import uuid
from datetime import UTC, datetime, timedelta


def sample(collected_at: datetime | None = None, **overrides) -> dict:
    s = {
        "sample_id": str(uuid.uuid4()),
        "collected_at": (collected_at or datetime.now(UTC)).isoformat(),
        "cpu_pct": 12.5,
        "mem_pct": 40.0,
        "disk_root_pct": 55.0,
        "net_rx_bps": 1200.0,
        "net_tx_bps": 800.0,
        "uptime_s": 3600,
    }
    s.update(overrides)
    return s


def batch(*samples: dict) -> dict:
    return {
        "schema_version": 1,
        "agent_version": "0.1.0",
        "host": {
            "hostname": "sim-host",
            "os_name": "Ubuntu",
            "os_version": "24.04",
            "kernel": "6.8.0",
        },
        "samples": list(samples),
    }


def series(now: datetime, count: int, step_s: int = 30, **values) -> list[dict]:
    """`count` samples ending 5 s before `now`, oldest first."""
    return [
        sample(now - timedelta(seconds=5 + step_s * i), **values) for i in reversed(range(count))
    ]


def auth(key: str) -> dict:
    return {"Authorization": f"Bearer {key}"}


def now_utc() -> datetime:
    return datetime.now(UTC)


ALL_CHECKS = (
    "firewall",
    "ssh_root_login",
    "ssh_password_auth",
    "listening_services",
    "file_permissions",
    "security_updates",
)


def check(check_id: str, status: str = "passed", **kw) -> dict:
    c = {
        "check_id": check_id,
        "check_version": 1,
        "status": status,
        "summary": f"{check_id} {status}",
        "evidence": {},
    }
    if check_id == "listening_services":
        c["evidence"] = {
            "sockets": [
                {"proto": "tcp", "port": 22, "address": "0.0.0.0", "scope": "public"},
                {"proto": "tcp", "port": 5432, "address": "127.0.0.1", "scope": "loopback"},
            ]
        }
    c.update(kw)
    return c


def assessment(
    collected_at: datetime | None = None,
    results: list | None = None,
    assessment_id: str | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "agent_version": "0.2.0",
        "assessment_id": assessment_id or str(uuid.uuid4()),
        "collected_at": (collected_at or datetime.now(UTC)).isoformat(),
        "results": results if results is not None else [check(c) for c in ALL_CHECKS],
    }


def event(kind: str = "ssh_failed", occurred_at: datetime | None = None, **kw) -> dict:
    e = {
        "event_id": str(uuid.uuid4()),
        "kind": kind,
        "occurred_at": (occurred_at or datetime.now(UTC)).isoformat(),
        "source_ip": "203.0.113.50",
        "username": None,
        "user_valid": False,
        "auth_method": "password",
    }
    e.update(kw)
    return e


def events(*evs: dict) -> dict:
    return {"schema_version": 1, "agent_version": "0.2.0", "events": list(evs)}
