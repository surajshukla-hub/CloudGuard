"""Evaluator + alert API against PostgreSQL, with an injected clock."""

from datetime import timedelta

from sqlalchemy import select

from app.models import Alert, Server
from app.modules.alerts.evaluator import evaluate_all
from tests.helpers import auth, batch, now_utc, sample, series

INGEST = "/api/v1/ingest/metrics"


def _push(anon, key, samples):
    r = anon.post(INGEST, json=batch(*samples), headers=auth(key))
    assert r.status_code == 200, r.text
    return r.json()


def _active(db):
    db.expire_all()
    return db.scalars(select(Alert).where(Alert.status != "resolved")).all()


def test_cpu_alert_fires_once_and_auto_resolves(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _push(anon, key, series(now, 5, cpu_pct=97.0))
    evaluate_all(db, now)
    evaluate_all(db, now + timedelta(seconds=1))  # second pass must not duplicate
    alerts = _active(db)
    assert [a.fingerprint.split(":")[0] for a in alerts] == ["cpu_high"]
    assert alerts[0].severity == "warning" and alerts[0].trigger_value == 97.0

    _push(anon, key, [sample(now + timedelta(seconds=20), cpu_pct=10.0)])
    evaluate_all(db, now + timedelta(seconds=30))
    assert _active(db) == []
    resolved = db.scalars(select(Alert)).one()
    assert resolved.resolution == "auto"


def test_short_spike_does_not_fire(anon, registered, db):
    now = now_utc()
    _push(anon, registered["api_key"], series(now, 2, cpu_pct=99.0))
    evaluate_all(db, now)
    assert _active(db) == []


def test_replayed_backlog_does_not_fire(anon, registered, db):
    now = now_utc()
    backlog = series(now - timedelta(hours=1), 20, cpu_pct=99.0, mem_pct=99.0, disk_root_pct=99.0)
    _push(anon, registered["api_key"], backlog + [sample(now, cpu_pct=20.0)])
    evaluate_all(db, now)
    assert _active(db) == []


def test_disk_and_memory_rules(anon, registered, db):
    now = now_utc()
    _push(anon, registered["api_key"], series(now, 5, mem_pct=90.0, disk_root_pct=95.0))
    evaluate_all(db, now)
    assert sorted(a.fingerprint.split(":")[0] for a in _active(db)) == ["disk_high", "mem_high"]


def test_offline_alert_and_recovery(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _push(anon, key, [sample(now)])
    evaluate_all(db, now + timedelta(seconds=60))
    assert _active(db) == []
    evaluate_all(db, now + timedelta(seconds=120))
    [alert] = _active(db)
    assert alert.fingerprint.startswith("server_offline") and alert.severity == "critical"
    # Agent comes back: heartbeat is the server's receive time, so recovery is immediate.
    _push(anon, key, [sample()])
    evaluate_all(db, now_utc())
    assert _active(db) == []


def test_pending_server_is_not_offline(registered, db):
    evaluate_all(db, now_utc() + timedelta(hours=1))
    assert _active(db) == []


def test_revoked_server_alerts_resolved(admin, anon, registered, db):
    key, sid = registered["api_key"], registered["server"]["id"]
    now = now_utc()
    _push(anon, key, [sample(now)])
    evaluate_all(db, now + timedelta(seconds=200))
    assert len(_active(db)) == 1
    admin.post(f"/api/v1/servers/{sid}/revoke")
    evaluate_all(db, now + timedelta(seconds=215))
    assert _active(db) == []


def test_acknowledge_then_resolve_via_api(admin, viewer, anon, registered, db):
    now = now_utc()
    _push(anon, registered["api_key"], series(now, 5, disk_root_pct=99.0))
    evaluate_all(db, now)
    [alert] = admin.get("/api/v1/alerts").json()
    aid = alert["id"]
    assert alert["status"] == "open" and alert["server_is_simulated"] is True

    assert viewer.post(f"/api/v1/alerts/{aid}/acknowledge").status_code == 403
    ack = admin.post(f"/api/v1/alerts/{aid}/acknowledge").json()
    assert ack["status"] == "acknowledged" and ack["acknowledged_by"] == "admin"
    assert admin.post(f"/api/v1/alerts/{aid}/acknowledge").status_code == 409

    # Acknowledged alerts still deduplicate: no second alert while the condition persists.
    evaluate_all(db, now + timedelta(seconds=5))
    assert len(admin.get("/api/v1/alerts").json()) == 1

    res = admin.post(f"/api/v1/alerts/{aid}/resolve").json()
    assert res["status"] == "resolved" and res["resolution"] == "manual"
    assert admin.get("/api/v1/alerts?status=active").json() == []
    assert len(admin.get("/api/v1/alerts?status=resolved").json()) == 1


def test_alert_rules_listing(viewer):
    rules = {r["key"]: r for r in viewer.get("/api/v1/alert-rules").json()}
    assert set(rules) == {
        "cpu_high",
        "mem_high",
        "disk_high",
        "server_offline",
        "ssh_bruteforce",
        "check_failed",
    }
    assert rules["ssh_bruteforce"]["quiet_seconds"] == 900
    assert rules["server_offline"]["duration_seconds"] == 90
    assert rules["cpu_high"]["clear_threshold"] == 85


def test_retention_removes_old_samples(anon, registered, db, monkeypatch):
    from app.worker import run_retention

    now = now_utc()
    _push(anon, registered["api_key"], [sample(now)])
    server = db.scalars(select(Server)).one()
    from app.models import MetricSample

    db.add(
        MetricSample(
            server_id=server.id,
            sample_id=__import__("uuid").uuid4(),
            collected_at=now - timedelta(days=30),
            received_at=now,
            cpu_pct=1,
            mem_pct=1,
            disk_root_pct=1,
        )
    )
    db.commit()
    removed, _ = run_retention(db)
    assert removed == 1
