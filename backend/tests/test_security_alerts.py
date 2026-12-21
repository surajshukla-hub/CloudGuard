"""Batch 2 alert rules: SSH brute force and failed security checks."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.models import Alert
from app.modules.alerts.evaluator import evaluate_all
from app.modules.alerts.rules import Decision, evaluate_bruteforce, evaluate_check
from tests.helpers import assessment, auth, batch, check, event, events, now_utc, sample

A = "/api/v1/ingest/assessments"
E = "/api/v1/ingest/events"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


# ---- pure semantics -----------------------------------------------------------


def test_bruteforce_semantics():
    recent = NOW - timedelta(seconds=30)
    assert evaluate_bruteforce(5, recent, NOW, 5, 900, True) is Decision.FIRE
    assert evaluate_bruteforce(4, recent, NOW, 5, 900, True) is Decision.HOLD
    assert evaluate_bruteforce(0, NOW - timedelta(seconds=901), NOW, 5, 900, True) is Decision.CLEAR
    assert evaluate_bruteforce(0, None, NOW, 5, 900, True) is Decision.CLEAR
    # silence from an offline agent is not evidence the attack stopped
    assert evaluate_bruteforce(0, None, NOW, 5, 900, False) is Decision.HOLD


def test_check_semantics():
    fresh, old = NOW - timedelta(minutes=5), NOW - timedelta(hours=2)
    assert evaluate_check("failed", fresh, NOW, 2700) is Decision.FIRE
    assert evaluate_check("passed", fresh, NOW, 2700) is Decision.CLEAR
    assert evaluate_check("warning", fresh, NOW, 2700) is Decision.CLEAR
    assert evaluate_check("unknown", fresh, NOW, 2700) is Decision.HOLD
    assert evaluate_check("failed", old, NOW, 2700) is Decision.HOLD
    assert evaluate_check(None, None, NOW, 2700) is Decision.HOLD


# ---- evaluator against PostgreSQL ------------------------------------------------


def _active(db, prefix=None):
    db.expire_all()
    alerts = db.scalars(select(Alert).where(Alert.status != "resolved")).all()
    return [a for a in alerts if prefix is None or a.fingerprint.startswith(prefix)]


def _online(anon, key, at=None):
    anon.post("/api/v1/ingest/metrics", json=batch(sample(at)), headers=auth(key))


def test_five_failures_from_one_ip_fire_once(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _online(anon, key)
    fails = [event(occurred_at=now - timedelta(seconds=10 * i)) for i in range(5)]
    anon.post(E, json=events(*fails, event(source_ip="198.51.100.9")), headers=auth(key))
    evaluate_all(db, now)
    evaluate_all(db, now + timedelta(seconds=15))
    [alert] = _active(db, "ssh_bruteforce")
    assert alert.subject == "203.0.113.50" and alert.severity == "critical"
    assert alert.trigger_value == 5.0 and "203.0.113.50" in alert.title


def test_four_failures_or_spread_out_do_not_fire(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _online(anon, key)
    four = [event(occurred_at=now - timedelta(seconds=10 * i)) for i in range(4)]
    spread = [
        event(source_ip="198.51.100.1", occurred_at=now - timedelta(seconds=90 * i))
        for i in range(5)
    ]  # 5 failures over 6 minutes: only 4 inside any 5-minute window
    anon.post(E, json=events(*four, *spread), headers=auth(key))
    evaluate_all(db, now)
    assert _active(db, "ssh_bruteforce") == []


def test_replayed_old_failures_do_not_fire(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _online(anon, key)
    old = [event(occurred_at=now - timedelta(hours=2, seconds=i)) for i in range(20)]
    anon.post(E, json=events(*old), headers=auth(key))
    evaluate_all(db, now)
    assert _active(db, "ssh_bruteforce") == []


def test_bruteforce_resolves_after_quiet_period_only_when_online(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    _online(anon, key)
    anon.post(
        E,
        json=events(*[event(occurred_at=now - timedelta(seconds=i)) for i in range(6)]),
        headers=auth(key),
    )
    evaluate_all(db, now)
    assert len(_active(db, "ssh_bruteforce")) == 1
    evaluate_all(db, now + timedelta(minutes=10))  # within quiet period (15 min)
    assert len(_active(db, "ssh_bruteforce")) == 1
    evaluate_all(db, now + timedelta(minutes=16))  # quiet, but agent now offline -> hold
    assert len(_active(db, "ssh_bruteforce")) == 1
    from app.models import Server

    srv = db.scalars(select(Server)).one()
    srv.last_seen_at = now + timedelta(minutes=16)  # agent reports again (simulated clock)
    db.commit()
    evaluate_all(db, now + timedelta(minutes=16, seconds=10))  # online and >15 min quiet
    assert _active(db, "ssh_bruteforce") == []


def test_failed_check_alert_per_check_and_auto_resolve(anon, registered, db):
    key = registered["api_key"]
    now = now_utc() - timedelta(minutes=15)
    anon.post(
        A,
        json=assessment(
            now,
            [
                check("firewall", "failed"),
                check("ssh_password_auth", "failed"),
                check("security_updates", "unknown", reason="permission_denied"),
            ],
        ),
        headers=auth(key),
    )
    evaluate_all(db, now)
    evaluate_all(db, now + timedelta(seconds=15))
    subjects = sorted(a.subject for a in _active(db, "check_failed"))
    assert subjects == ["firewall", "ssh_password_auth"]  # unknown never alerts

    # firewall fixed; password auth becomes unknown (e.g. sudo rule removed): HOLD, not resolve
    later = now + timedelta(minutes=15)
    anon.post(
        A,
        json=assessment(
            later,
            [
                check("firewall", "passed"),
                check("ssh_password_auth", "unknown", reason="permission_denied"),
            ],
        ),
        headers=auth(key),
    )
    evaluate_all(db, later + timedelta(seconds=1))
    assert [a.subject for a in _active(db, "check_failed")] == ["ssh_password_auth"]


def test_stale_failed_check_neither_opens_nor_resolves(anon, registered, db):
    key = registered["api_key"]
    now = now_utc()
    anon.post(
        A,
        json=assessment(now - timedelta(hours=2), [check("firewall", "failed")]),
        headers=auth(key),
    )
    evaluate_all(db, now)
    assert _active(db, "check_failed") == []


def test_revoked_server_resolves_security_alerts(admin, anon, registered, db):
    key, sid = registered["api_key"], registered["server"]["id"]
    now = now_utc()
    _online(anon, key)
    anon.post(E, json=events(*[event() for _ in range(5)]), headers=auth(key))
    anon.post(A, json=assessment(now, [check("firewall", "failed")]), headers=auth(key))
    now = now_utc()
    evaluate_all(db, now)
    assert len(_active(db)) == 2
    admin.post(f"/api/v1/servers/{sid}/revoke")
    evaluate_all(db, now + timedelta(seconds=15))
    assert _active(db) == []


def test_security_alerts_in_alert_api(admin, anon, registered, db):
    key = registered["api_key"]
    _online(anon, key)
    anon.post(E, json=events(*[event() for _ in range(5)]), headers=auth(key))
    evaluate_all(db, now_utc())
    [a] = admin.get("/api/v1/alerts").json()
    assert a["rule_key"] == "ssh_bruteforce" and a["subject"] == "203.0.113.50"
    ack = admin.post(f"/api/v1/alerts/{a['id']}/acknowledge").json()
    assert ack["status"] == "acknowledged"
