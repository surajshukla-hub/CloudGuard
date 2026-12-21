"""Batch 2: assessment and event ingestion, posture APIs, allowlist and privacy rules."""

from datetime import timedelta

from sqlalchemy import func, select

from app.models import CheckResult, SecurityEvent
from tests.helpers import assessment, auth, check, event, events, now_utc

A = "/api/v1/ingest/assessments"
E = "/api/v1/ingest/events"


def test_assessment_ingest_and_latest_view(admin, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    r = anon.post(A, json=assessment(), headers=auth(key))
    assert r.status_code == 200 and r.json()["accepted"] == 6
    view = admin.get(f"/api/v1/servers/{sid}/security").json()
    assert [c["check_id"] for c in view["results"]] == [
        "firewall",
        "ssh_root_login",
        "ssh_password_auth",
        "listening_services",
        "file_permissions",
        "security_updates",
    ]
    assert view["stale"] is False and view["service_allowlist"] is None
    listening = next(c for c in view["results"] if c["check_id"] == "listening_services")
    # The server, not the agent, decides this status: no policy -> warning
    assert listening["status"] == "warning" and listening["reason"] == "no_policy"
    assert "tcp/22" in listening["summary"] and "5432" not in listening["summary"]


def test_assessment_idempotent_and_newest_wins(admin, anon, registered, db):
    key, sid = registered["api_key"], registered["server"]["id"]
    first = assessment(now_utc() - timedelta(minutes=15))
    anon.post(A, json=first, headers=auth(key))
    again = anon.post(A, json=first, headers=auth(key)).json()
    assert again == {"accepted": 0, "duplicates": 6, "rejected": 0}
    anon.post(A, json=assessment(results=[check("firewall", "failed")]), headers=auth(key))
    view = admin.get(f"/api/v1/servers/{sid}/security").json()
    fw = next(c for c in view["results"] if c["check_id"] == "firewall")
    assert fw["status"] == "failed"
    assert db.scalar(select(func.count()).select_from(CheckResult)) == 7


def test_assessment_validation(anon, registered):
    key = registered["api_key"]
    bad = [
        assessment(results=[check("rootkit_scan")]),  # unknown check id
        assessment(results=[check("firewall", "secure")]),  # bad status
        assessment(results=[check("firewall", reason="because")]),  # bad reason
        assessment(results=[check("firewall"), check("firewall")]),  # duplicate
        assessment(results=[check("firewall", evidence={"x": "y" * 20000})]),  # too large
        assessment(results=[check("firewall", extra=1)]),  # unknown field
        assessment(results=[]),
    ]
    for payload in bad:
        assert anon.post(A, json=payload, headers=auth(key)).status_code == 422
    assert anon.post(A, json=assessment()).status_code == 401


def test_out_of_window_assessment_rejected(anon, registered):
    old = assessment(now_utc() - timedelta(days=3))
    r = anon.post(A, json=old, headers=auth(registered["api_key"])).json()
    assert r["accepted"] == 0 and r["rejected"] == 6


def test_stale_assessment_flagged(admin, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    anon.post(A, json=assessment(now_utc() - timedelta(hours=2)), headers=auth(key))
    view = admin.get(f"/api/v1/servers/{sid}/security").json()
    assert view["stale"] is True and all(c["stale"] for c in view["results"])
    row = admin.get("/api/v1/security/posture").json()["rows"][0]
    assert row["stale"] is True


def test_allowlist_controls_listening_status(admin, viewer, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    anon.post(A, json=assessment(), headers=auth(key))
    url = f"/api/v1/servers/{sid}/service-allowlist"
    assert viewer.put(url, json={"entries": ["tcp/22"]}).status_code == 403
    assert admin.put(url, json={"entries": ["tcp/99999"]}).status_code == 422
    assert admin.put(url, json={"entries": ["ssh"]}).status_code == 422

    def listening(view):
        return next(c for c in view["results"] if c["check_id"] == "listening_services")

    view = admin.put(url, json={"entries": ["tcp/443"]}).json()
    assert view["service_allowlist"] == ["tcp/443"]
    assert listening(view)["status"] == "failed"  # re-evaluated immediately
    view = admin.put(url, json={"entries": [" TCP/22 ", "tcp/22", "tcp/443"]}).json()
    assert view["service_allowlist"] == ["tcp/22", "tcp/443"]
    assert listening(view)["status"] == "passed"
    # next assessment is evaluated against the stored policy too
    anon.post(A, json=assessment(), headers=auth(key))
    assert listening(admin.get(f"/api/v1/servers/{sid}/security").json())["status"] == "passed"


def test_posture_counts(admin, anon, registered):
    anon.post(
        A,
        json=assessment(
            results=[
                check("firewall", "failed"),
                check("ssh_root_login", "unknown", reason="permission_denied"),
            ]
        ),
        headers=auth(registered["api_key"]),
    )
    admin.post("/api/v1/servers", json={"name": "never-assessed"})
    p = admin.get("/api/v1/security/posture").json()
    assert p["totals"] == {"passed": 0, "warning": 0, "failed": 1, "unknown": 1}
    assert p["servers_assessed"] == 1 and p["servers_never_assessed"] == 1
    assert len(p["check_ids"]) == 6


def test_event_ingest_dedup_and_window(anon, registered, db):
    key = registered["api_key"]
    e = event()
    r = anon.post(
        E,
        json=events(
            e,
            event(occurred_at=now_utc() + timedelta(hours=1)),
            event(occurred_at=now_utc() - timedelta(days=2)),
        ),
        headers=auth(key),
    ).json()
    assert r == {"accepted": 1, "duplicates": 0, "rejected": 2}
    assert anon.post(E, json=events(e), headers=auth(key)).json()["duplicates"] == 1
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 1


def test_event_privacy_minimisation(anon, registered, db):
    key = registered["api_key"]
    anon.post(
        E,
        json=events(
            # attempted name of a non-existent account: never stored, even if sent
            event(username="Hunter2!secret", user_valid=False),
            event(username="admin", user_valid=False),
            # valid accounts are kept, malformed names are dropped
            event(username="alice", user_valid=True),
            event("ssh_success", username="bob", user_valid=True, auth_method="publickey"),
            event("sudo_command", source_ip=None, username="carol", target_user="root"),
            event("sudo_failed", source_ip=None, username="bad name; rm -rf"),
        ),
        headers=auth(key),
    )
    rows = {(e.kind, e.username) for e in db.scalars(select(SecurityEvent))}
    assert ("ssh_failed", None) in rows and ("ssh_failed", "alice") in rows
    assert ("ssh_success", "bob") in rows and ("sudo_command", "carol") in rows
    assert ("sudo_failed", None) in rows
    assert all(u not in {"Hunter2!secret", "admin"} for _, u in rows)


def test_event_validation(anon, registered):
    key = registered["api_key"]
    for bad in (
        event(kind="kernel_panic"),
        event(source_ip="not-an-ip"),
        event(message="raw log line"),
        event(auth_method="pass word"),
    ):
        assert anon.post(E, json=events(bad), headers=auth(key)).status_code == 422


def test_event_listing_filters_and_top_sources(admin, viewer, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    anon.post(
        E,
        json=events(
            *[event(source_ip="203.0.113.50") for _ in range(3)],
            event(source_ip="198.51.100.7"),
            event("ssh_success", source_ip="192.0.2.10", username="alice", user_valid=True),
            event("sudo_command", source_ip=None, username="alice", target_user="root"),
            event(occurred_at=now_utc() - timedelta(hours=3)),
        ),
        headers=auth(key),
    )
    page = viewer.get("/api/v1/security/events?range=24h").json()
    assert page["total"] == 7 and page["items"][0]["server_is_simulated"] is True
    assert viewer.get("/api/v1/security/events?range=1h").json()["total"] == 6
    assert viewer.get("/api/v1/security/events?kind=sudo_command").json()["total"] == 1
    assert (
        viewer.get(f"/api/v1/security/events?source_ip=203.0.113.50&server_id={sid}").json()[
            "total"
        ]
        == 4
    )
    assert viewer.get("/api/v1/security/events?limit=2&offset=2").json()["items"].__len__() == 2
    assert viewer.get("/api/v1/security/events?source_ip=x';--").status_code == 422
    top = viewer.get("/api/v1/security/events/top-sources").json()
    assert top[0] == {**top[0], "source_ip": "203.0.113.50", "failures": 4, "servers": 1}


def test_batch1_metrics_agent_still_works(anon, registered):
    """Backward compatibility: an agent that only sends metrics is unaffected."""
    from tests.helpers import batch, sample

    r = anon.post(
        "/api/v1/ingest/metrics", json=batch(sample()), headers=auth(registered["api_key"])
    )
    assert r.status_code == 200 and r.json()["accepted"] == 1


def test_retention_prunes_security_data(anon, registered, db, monkeypatch):
    from app.config import get_settings
    from app.worker import run_retention

    key = registered["api_key"]
    anon.post(
        E,
        json=events(event(occurred_at=now_utc() - timedelta(hours=20)), event()),
        headers=auth(key),
    )
    monkeypatch.setattr(get_settings(), "event_retention_days", 0)
    run_retention(db)
    assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 0
