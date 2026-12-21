from tests.conftest import ADMIN_PW, login


def test_login_sets_hardened_cookie(anon, users):
    r = anon.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 200
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    body = r.json()
    assert body["user"] == {"id": 1, "username": "admin", "role": "admin"}
    assert len(body["csrf_token"]) >= 32
    assert "password" not in r.text


def test_wrong_password_and_unknown_user_look_identical(anon, users):
    a = anon.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-pass-123"})
    b = anon.post("/api/v1/auth/login", json={"username": "ghost", "password": "wrong-pass-123"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_login_throttled_after_repeated_failures(anon, users):
    for _ in range(5):
        anon.post("/api/v1/auth/login", json={"username": "admin", "password": "nope-nope-nope"})
    r = anon.post("/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PW})
    assert r.status_code == 429


def test_protected_endpoints_require_session(anon):
    assert anon.get("/api/v1/servers").status_code == 401
    assert anon.get("/api/v1/auth/me").status_code == 401


def test_csrf_required_for_state_changes(admin):
    token = admin.headers.pop("X-CSRF-Token")
    r = admin.post("/api/v1/servers", json={"name": "x1"})
    assert r.status_code == 403
    admin.headers["X-CSRF-Token"] = "forged-token-value"
    assert admin.post("/api/v1/servers", json={"name": "x1"}).status_code == 403
    admin.headers["X-CSRF-Token"] = token
    assert admin.post("/api/v1/servers", json={"name": "x1"}).status_code == 201


def test_logout_invalidates_session(admin):
    assert admin.post("/api/v1/auth/logout").status_code == 204
    assert admin.get("/api/v1/auth/me").status_code == 401


def test_viewer_is_read_only(viewer, registered):
    assert viewer.get("/api/v1/servers").status_code == 200
    assert viewer.post("/api/v1/servers", json={"name": "v1"}).status_code == 403
    sid = registered["server"]["id"]
    assert viewer.post(f"/api/v1/servers/{sid}/revoke").status_code == 403
    assert viewer.get("/api/v1/users").status_code == 403


def test_admin_creates_user_with_password_policy(admin, anon):
    weak = admin.post(
        "/api/v1/users", json={"username": "bob", "password": "short", "role": "viewer"}
    )
    assert weak.status_code == 422
    ok = admin.post(
        "/api/v1/users", json={"username": "bob", "password": "long-enough-pass", "role": "viewer"}
    )
    assert ok.status_code == 201 and "password" not in ok.text
    login(anon, "bob", "long-enough-pass")


def test_failed_login_audit_does_not_store_username(anon, users, db):
    anon.post("/api/v1/auth/login", json={"username": "admin", "password": "bad-password-1"})
    from sqlalchemy import select

    from app.models import AuditLog

    entry = db.scalars(select(AuditLog).where(AuditLog.action == "auth.login_failed")).one()
    assert entry.details is None and entry.actor_label == "anonymous"
