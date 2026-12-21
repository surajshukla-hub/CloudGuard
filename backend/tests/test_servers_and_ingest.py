from datetime import timedelta

from sqlalchemy import func, select

from app.models import MetricSample
from tests.helpers import auth, batch, now_utc, sample

INGEST = "/api/v1/ingest/metrics"


def test_register_returns_key_once_and_never_again(admin, registered):
    key = registered["api_key"]
    assert key.startswith("cgk_") and len(key) > 40
    sid = registered["server"]["id"]
    assert registered["server"]["status"] == "pending"
    for path in ("/api/v1/servers", f"/api/v1/servers/{sid}"):
        text = admin.get(path).text
        assert key not in text and "api_key_hash" not in text


def test_duplicate_server_name_conflicts(admin, registered):
    assert admin.post("/api/v1/servers", json={"name": "web-01"}).status_code == 409


def test_ingest_requires_valid_key(anon, registered):
    assert anon.post(INGEST, json=batch(sample())).status_code == 401
    bad = "cgk_0000000000_" + "x" * 43
    assert anon.post(INGEST, json=batch(sample()), headers=auth(bad)).status_code == 401
    assert anon.post(INGEST, json=batch(sample()), headers=auth("garbage")).status_code == 401


def test_ingest_stores_and_updates_heartbeat(admin, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    r = anon.post(INGEST, json=batch(sample()), headers=auth(key))
    assert r.status_code == 200 and r.json() == {"accepted": 1, "duplicates": 0, "rejected": 0}
    srv = admin.get(f"/api/v1/servers/{sid}").json()
    assert srv["status"] == "online"
    assert srv["hostname"] == "sim-host" and srv["latest"]["cpu_pct"] == 12.5


def test_metric_ingest_is_idempotent(anon, registered, db):
    key = registered["api_key"]
    s = sample()
    anon.post(INGEST, json=batch(s), headers=auth(key))
    r = anon.post(INGEST, json=batch(s, sample()), headers=auth(key))
    assert r.json() == {"accepted": 1, "duplicates": 1, "rejected": 0}
    assert db.scalar(select(func.count()).select_from(MetricSample)) == 2


def test_out_of_window_samples_rejected(anon, registered):
    key = registered["api_key"]
    future = sample(now_utc() + timedelta(minutes=10))
    ancient = sample(now_utc() - timedelta(days=3))
    r = anon.post(INGEST, json=batch(future, ancient, sample()), headers=auth(key))
    assert r.json() == {"accepted": 1, "duplicates": 0, "rejected": 2}


def test_payload_validation(anon, registered):
    key = registered["api_key"]
    for bad in (
        batch(sample(cpu_pct=150)),
        batch(sample(collected_at=None) | {"collected_at": "2026-01-01T00:00:00"}),  # naive
        batch(sample() | {"unexpected": 1}),
        {**batch(sample()), "schema_version": 99},
        batch(),
    ):
        assert anon.post(INGEST, json=bad, headers=auth(key)).status_code == 422


def test_rotate_and_revoke(admin, anon, registered):
    old, sid = registered["api_key"], registered["server"]["id"]
    new = admin.post(f"/api/v1/servers/{sid}/rotate-key").json()["api_key"]
    assert anon.post(INGEST, json=batch(sample()), headers=auth(old)).status_code == 401
    assert anon.post(INGEST, json=batch(sample()), headers=auth(new)).status_code == 200
    assert admin.post(f"/api/v1/servers/{sid}/revoke").json()["status"] == "revoked"
    assert anon.post(INGEST, json=batch(sample()), headers=auth(new)).status_code == 401


def test_metrics_history_is_bucketed(admin, anon, registered):
    key, sid = registered["api_key"], registered["server"]["id"]
    now = now_utc()
    samples = [sample(now - timedelta(minutes=m), cpu_pct=float(m)) for m in range(0, 50, 5)]
    anon.post(INGEST, json=batch(*samples), headers=auth(key))
    r = admin.get(f"/api/v1/servers/{sid}/metrics?range=1h").json()
    assert r["bucket_seconds"] == 30
    assert sum(p["samples"] for p in r["points"]) == 10
    assert r["points"] == sorted(r["points"], key=lambda p: p["t"])
    assert admin.get(f"/api/v1/servers/{sid}/metrics?range=99y").status_code == 422


def test_delete_server_cascades(admin, anon, registered, db):
    key, sid = registered["api_key"], registered["server"]["id"]
    anon.post(INGEST, json=batch(sample()), headers=auth(key))
    assert admin.delete(f"/api/v1/servers/{sid}").status_code == 204
    assert db.scalar(select(func.count()).select_from(MetricSample)) == 0


def test_overview_counts(admin, anon, registered):
    anon.post(INGEST, json=batch(sample()), headers=auth(registered["api_key"]))
    admin.post("/api/v1/servers", json={"name": "db-01"})
    ov = admin.get("/api/v1/overview").json()
    assert ov["servers_total"] == 2
    assert ov["servers_by_status"]["online"] == 1 and ov["servers_by_status"]["pending"] == 1
    assert ov["simulated_servers"] == 1
