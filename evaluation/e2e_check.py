"""CloudGuard end-to-end verification against a running deployment.

Covers: TLS configuration and headers, authentication, CSRF, RBAC, agent key rotation and
revocation, idempotent ingestion and event deduplication, privacy minimisation, unknown and
stale assessments, failed-check alert lifecycle (open -> acknowledge -> automatic recovery),
brute-force detection and deduplication, manual resolution, and offline detection/recovery.

Docker (through Caddy, TLS verified against Caddy's CA):
    docker compose --profile eval run --rm eval e2e_check.py
Local development server:
    python evaluation/e2e_check.py --base http://127.0.0.1:8000

Credentials are prompted for (or read from CG_ADMIN_USER/CG_ADMIN_PASSWORD and, optionally,
CG_VIEWER_USER/CG_VIEWER_PASSWORD). Temporary simulated servers named e2e-* are created and
deleted at the end. Results: evaluation/results/<timestamp>-e2e.{json,md}.
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
import time
import traceback
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlparse

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from cgclient import (  # noqa: E402
    DEFAULT_CA,
    Agent,
    Dashboard,
    ago,
    check,
    credentials,
    sample,
    ssh_failure,
    tls_verify,
    unique,
    utcnow,
)

RESULTS: list[dict] = []


def record(area: str, name: str, status: str, detail: str = "") -> None:
    RESULTS.append({"area": area, "check": name, "status": status, "detail": detail})
    mark = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[status]
    print(f"[{mark}] {area}: {name}" + (f" - {detail}" if detail else ""), flush=True)


def expect(area: str, name: str, ok: bool, detail: str = "") -> bool:
    record(area, name, "PASS" if ok else "FAIL", detail)
    return ok


# ---- TLS and headers ---------------------------------------------------------------


def tls_checks(base: str, ca: str | None) -> None:
    u = urlparse(base)
    if u.scheme != "https":
        record("TLS", "all TLS checks", "SKIP", "target is plain HTTP (development server)")
        return
    host, port = u.hostname, u.port or 443
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    try:
        with (
            socket.create_connection((host, port), timeout=10) as raw,
            ctx.wrap_socket(raw, server_hostname=host) as tls,
        ):
            version, cert = tls.version(), tls.getpeercert()
        expect(
            "TLS",
            "certificate verifies against the configured CA",
            True,
            f"{version}, subject {dict(x[0] for x in cert['subject']).get('commonName', '')!r}"
            f", SAN {[v for _, v in cert.get('subjectAltName', [])]}",
        )
        expect("TLS", "protocol is TLS 1.2 or newer", version in ("TLSv1.2", "TLSv1.3"), version)
    except ssl.SSLError as exc:
        expect("TLS", "certificate verifies against the configured CA", False, str(exc))
    try:
        with (
            socket.create_connection((host, port), timeout=10) as raw,
            ssl.create_default_context().wrap_socket(raw, server_hostname=host),
        ):
            pass
        expect(
            "TLS",
            "untrusted clients are rejected (no CA -> verification error)",
            False,
            "handshake succeeded without the CloudGuard CA",
        )
    except ssl.SSLCertVerificationError:
        expect("TLS", "untrusted clients are rejected (no CA -> verification error)", True)
    try:
        with socket.create_connection((host, port), timeout=10) as raw:
            weak = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            weak.check_hostname = False
            weak.verify_mode = ssl.CERT_NONE  # only to probe the server's protocol floor
            weak.maximum_version = ssl.TLSVersion.TLSv1_1
            weak.minimum_version = ssl.TLSVersion.TLSv1
            with weak.wrap_socket(raw, server_hostname=host):
                pass
        expect("TLS", "TLS 1.0/1.1 refused", False, "server accepted TLS <= 1.1")
    except (ssl.SSLError, OSError) as exc:
        expect("TLS", "TLS 1.0/1.1 refused", True, type(exc).__name__)
    try:
        r = httpx.get(f"http://{host}:80/api/v1/health", timeout=5, trust_env=False)
        expect(
            "TLS",
            "API not served over plain HTTP",
            r.status_code != 200,
            f"http://{host}:80 -> HTTP {r.status_code}",
        )
    except httpx.HTTPError as exc:
        expect("TLS", "API not served over plain HTTP", True, f"port 80: {type(exc).__name__}")

    page = httpx.get(f"{base}/", verify=tls_verify(ca), trust_env=False)
    h = page.headers
    expect(
        "Headers",
        "dashboard has a strict Content-Security-Policy",
        "default-src 'self'" in h.get("content-security-policy", "")
        and "frame-ancestors 'none'" in h.get("content-security-policy", ""),
    )
    expect(
        "Headers",
        "X-Frame-Options DENY and nosniff",
        h.get("x-frame-options") == "DENY" and h.get("x-content-type-options") == "nosniff",
    )
    expect("Headers", "Referrer-Policy no-referrer", h.get("referrer-policy") == "no-referrer")
    expect("Headers", "no Server banner", "server" not in h, h.get("server", ""))
    api = httpx.get(f"{base}/api/v1/health", verify=tls_verify(ca), trust_env=False)
    expect("Headers", "API responses are not cached", api.headers.get("cache-control") == "no-store")


# ---- authentication, CSRF, RBAC ----------------------------------------------------------


def auth_checks(base: str, verify, admin: Dashboard, viewer: Dashboard | None, https: bool):
    anon = httpx.Client(base_url=base, verify=verify, trust_env=False)
    expect("Auth", "unauthenticated API access refused", anon.get("/api/v1/servers").status_code == 401)
    bad = anon.post(
        "/api/v1/auth/login",
        json={"username": admin.user["username"], "password": "definitely-wrong-password"},
    )
    expect("Auth", "wrong password refused", bad.status_code == 401)
    cookie = admin.login_response.headers.get("set-cookie", "").lower()
    expect(
        "Auth",
        "session cookie is HttpOnly and SameSite=Strict",
        "httponly" in cookie and "samesite=strict" in cookie,
    )
    if https:
        expect("Auth", "session cookie is Secure", "secure" in cookie)
    else:
        record("Auth", "session cookie is Secure", "SKIP", "plain HTTP development target")
    expect(
        "CSRF",
        "state change without CSRF token refused",
        admin.send("POST", "/servers", {"name": unique("e2e-nocsrf")}, csrf=False).status_code == 403,
    )
    if viewer is None:
        record("RBAC", "viewer checks", "SKIP", "no viewer credentials supplied")
        return
    expect(
        "RBAC",
        "viewer can read servers, posture and events",
        all(
            viewer.get(p).status_code == 200
            for p in ("/servers", "/security/posture", "/security/events", "/alerts")
        ),
    )
    r = viewer.send("POST", "/servers", {"name": unique("e2e-viewer")})
    expect(
        "RBAC",
        "viewer cannot register servers (with a valid CSRF token)",
        r.status_code == 403 and "Administrator" in r.text,
        f"HTTP {r.status_code}",
    )
    expect(
        "RBAC",
        "viewer cannot list or create users",
        viewer.get("/users").status_code == 403
        and viewer.send(
            "POST", "/users", {"username": "x", "password": "y" * 12, "role": "admin"}
        ).status_code
        == 403,
    )


def rbac_server_checks(viewer: Dashboard | None, server_id: str, alert_id: int | None):
    if viewer is None:
        return
    codes = [
        viewer.send("POST", f"/servers/{server_id}/rotate-key").status_code,
        viewer.send("POST", f"/servers/{server_id}/revoke").status_code,
        viewer.send("PUT", f"/servers/{server_id}/service-allowlist", {"entries": ["tcp/22"]}).status_code,
        viewer.send("DELETE", f"/servers/{server_id}").status_code,
    ]
    if alert_id is not None:
        codes.append(viewer.send("POST", f"/alerts/{alert_id}/acknowledge").status_code)
    expect(
        "RBAC",
        "viewer cannot rotate/revoke keys, edit allowlist, delete or acknowledge",
        set(codes) == {403},
        str(codes),
    )


# ---- agent credentials and ingestion ---------------------------------------------------


def key_checks(base, verify, admin: Dashboard, servers: list[str]):
    sid, key = admin.register(unique("e2e-keys"))
    servers.append(sid)
    listing = admin.get("/servers").text + admin.get(f"/servers/{sid}").text
    expect(
        "Keys",
        "agent key is never returned after registration",
        key not in listing and "api_key_hash" not in listing,
    )
    a = Agent(base, verify, key)
    expect("Keys", "valid key accepted", a.metrics(sample()).status_code == 200)
    new_key = admin.send("POST", f"/servers/{sid}/rotate-key").json()["api_key"]
    b = Agent(base, verify, new_key)
    expect(
        "Keys",
        "rotation: old key rejected, new key accepted",
        a.metrics(sample()).status_code == 401 and b.metrics(sample()).status_code == 200,
    )
    status = admin.send("POST", f"/servers/{sid}/revoke").json()["status"]
    expect(
        "Keys",
        "revocation: key rejected and server marked revoked",
        b.metrics(sample()).status_code == 401 and status == "revoked",
    )
    expect(
        "Keys",
        "malformed and forged keys rejected",
        Agent(base, verify, "garbage").metrics(sample()).status_code == 401
        and Agent(base, verify, "cgk_0123456789_" + "x" * 43).metrics(sample()).status_code == 401,
    )
    a.close()
    b.close()


def ingest_checks(base, verify, admin: Dashboard, servers: list[str]):
    sid, key = admin.register(unique("e2e-ingest"))
    servers.append(sid)
    a = Agent(base, verify, key)
    s = sample()
    a.metrics(s)
    r = a.metrics(s).json()
    expect(
        "Idempotency",
        "re-sent metric sample counted as duplicate",
        r == {"accepted": 0, "duplicates": 1, "rejected": 0},
        json.dumps(r),
    )
    r = a.metrics(sample(utcnow() + timedelta(minutes=10)), sample(ago(3 * 86400))).json()
    expect("Ingest", "samples outside the time window rejected", r["rejected"] == 2, json.dumps(r))
    ev = ssh_failure("198.51.100.200")
    ev["username"] = "Hunter2-secret"  # what a mistyped password in the username field looks like
    first, second = a.events(ev).json(), a.events(ev).json()
    expect(
        "Dedup",
        "re-sent security event counted as duplicate",
        first["accepted"] == 1 and second == {"accepted": 0, "duplicates": 1, "rejected": 0},
        f"{first} then {second}",
    )
    items = admin.get(f"/security/events?server_id={sid}&range=1h").json()["items"]
    expect(
        "Privacy",
        "attempted name of a non-existent account is not stored",
        len(items) == 1 and items[0]["username"] is None and "Hunter2" not in json.dumps(items),
    )
    bad = a.events({**ssh_failure("198.51.100.200"), "message": "raw log line"})
    expect("Ingest", "unknown fields (e.g. raw log text) refused", bad.status_code == 422)
    a.close()


# ---- assessments and alert lifecycle ------------------------------------------------------


def assessment_checks(base, verify, admin: Dashboard, viewer, servers: list[str], eval_wait: float):
    sid, key = admin.register(unique("e2e-posture"))
    servers.append(sid)
    a = Agent(base, verify, key)
    a.metrics(sample())

    a.assessment([check("security_updates", "unknown", "permission_denied")])
    stale_sid, stale_key = admin.register(unique("e2e-stale"))
    servers.append(stale_sid)
    st = Agent(base, verify, stale_key)
    st.metrics(sample())
    st.assessment([check("firewall", "failed")], collected_at=ago(2 * 3600))
    time.sleep(eval_wait)
    view = admin.get(f"/servers/{sid}/security").json()
    upd = view["results"][0]
    expect(
        "Assessments",
        "unknown result stored with reason and shown as unknown",
        upd["status"] == "unknown" and upd["reason"] == "permission_denied",
    )
    expect(
        "Assessments",
        "unknown result opens no alert",
        not [x for x in admin.alerts(sid, "active") if x["rule_key"] == "check_failed"],
    )
    stale = admin.get(f"/servers/{stale_sid}/security").json()
    expect(
        "Assessments",
        "2-hour-old assessment flagged stale",
        stale["stale"] is True and stale["results"][0]["stale"] is True,
    )
    expect(
        "Assessments",
        "stale failed result opens no alert",
        not [x for x in admin.alerts(stale_sid, "active") if x["rule_key"] == "check_failed"],
    )

    a.assessment([check("firewall", "failed")])
    opened = admin.wait_alert(sid, "check_failed", eval_wait * 2, subject="firewall")
    if not expect("Alerts", "fresh failed check opens a warning alert", bool(opened)):
        return
    rbac_server_checks(viewer, sid, opened["id"])
    ack = admin.send("POST", f"/alerts/{opened['id']}/acknowledge").json()
    expect(
        "Alerts",
        "acknowledgement recorded with user and time",
        ack["status"] == "acknowledged"
        and ack["acknowledged_by"] == admin.user["username"]
        and ack["acknowledged_at"] is not None,
    )
    a.assessment([check("firewall", "passed")])
    resolved = admin.wait_alert(sid, "check_failed", eval_wait * 2, status="resolved", subject="firewall")
    expect(
        "Recovery",
        "acknowledged alert auto-resolves when the check passes",
        bool(resolved) and resolved["resolution"] == "auto",
    )
    a.close()
    st.close()


def bruteforce_checks(base, verify, admin: Dashboard, servers: list[str], eval_wait: float):
    sid, key = admin.register(unique("e2e-bruteforce"))
    servers.append(sid)
    a = Agent(base, verify, key)
    a.metrics(sample())
    ip = "203.0.113.77"
    a.events(*[ssh_failure(ip, ago(40 - i * 5)) for i in range(4)])
    time.sleep(eval_wait)
    expect(
        "Brute force",
        "4 failures in 5 minutes do not alert",
        admin.wait_alert(sid, "ssh_bruteforce", 1) is None,
    )
    a.events(ssh_failure(ip), ssh_failure(ip))
    alert = admin.wait_alert(sid, "ssh_bruteforce", eval_wait * 2, subject=ip)
    if not expect(
        "Brute force",
        "5th failure opens a critical alert for the source IP",
        bool(alert) and alert["severity"] == "critical",
    ):
        return
    a.events(*[ssh_failure(ip) for _ in range(5)])
    time.sleep(eval_wait)
    active = [x for x in admin.alerts(sid, "active") if x["rule_key"] == "ssh_bruteforce"]
    expect("Brute force", "continued attack does not duplicate the alert", len(active) == 1)
    res = admin.send("POST", f"/alerts/{alert['id']}/resolve").json()
    expect(
        "Alerts",
        "manual resolution recorded",
        res["status"] == "resolved"
        and res["resolution"] == "manual"
        and res["resolved_by"] == admin.user["username"],
    )
    again = admin.wait_alert(sid, "ssh_bruteforce", eval_wait * 2, subject=ip)
    expect(
        "Alerts",
        "manually resolved alert re-opens while the attack is still in the window",
        bool(again) and again["id"] != alert["id"],
    )
    a.close()


def offline_checks(base, verify, admin: Dashboard, servers: list[str], eval_wait: float):
    sid, key = admin.register(unique("e2e-offline"))
    servers.append(sid)
    a = Agent(base, verify, key)
    a.metrics(sample())
    t0 = time.monotonic()
    alert = admin.wait_alert(sid, "server_offline", 90 + eval_wait * 3, poll=3)
    waited = time.monotonic() - t0
    expect(
        "Offline",
        "missing heartbeat opens a critical offline alert after > 90 s",
        bool(alert) and waited >= 85,
        f"after {waited:.0f} s",
    )
    a.metrics(sample())
    t1 = time.monotonic()
    back = admin.wait_alert(sid, "server_offline", eval_wait * 2, status="resolved")
    expect(
        "Recovery",
        "offline alert auto-resolves when the agent reports again",
        bool(back) and back["resolution"] == "auto",
        f"after {time.monotonic() - t1:.0f} s",
    )
    a.close()


def write_report(out_dir: Path, base: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    counts = {s: sum(1 for r in RESULTS if r["status"] == s) for s in ("PASS", "FAIL", "SKIP")}
    (out_dir / f"{stamp}-e2e.json").write_text(
        json.dumps(
            {"target": base, "finished_at": utcnow().isoformat(), "counts": counts, "results": RESULTS},
            indent=2,
        )
    )
    lines = [
        f"# CloudGuard end-to-end verification ({stamp})",
        "",
        f"Target: `{base}` · PASS {counts['PASS']} · FAIL {counts['FAIL']} · SKIP {counts['SKIP']}",
        "",
        "| Area | Check | Result | Detail |",
        "|---|---|---|---|",
    ]
    lines += [
        f"| {r['area']} | {r['check']} | {r['status']} | {r['detail'].replace('|', '/')} |" for r in RESULTS
    ]
    path = out_dir / f"{stamp}-e2e.md"
    path.write_text("\n".join(lines) + "\n")
    return path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://caddy")
    ap.add_argument(
        "--ca-cert", default=None, help=f"CA bundle for https targets (default in Docker: {DEFAULT_CA})"
    )
    ap.add_argument(
        "--eval-wait",
        type=float,
        default=20.0,
        help="seconds to wait for one alert-evaluation cycle (worker runs every 15 s)",
    )
    ap.add_argument("--skip-offline", action="store_true", help="skip the ~2-minute offline test")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    args = ap.parse_args()
    https = args.base.startswith("https")
    ca = args.ca_cert or (DEFAULT_CA if https and Path(DEFAULT_CA).exists() else None)
    verify = tls_verify(ca)

    admin_cred = credentials("ADMIN", "Admin")
    viewer_cred = credentials("VIEWER", "Viewer", required=False)
    servers: list[str] = []
    admin = viewer = None
    try:
        tls_checks(args.base, ca)
        admin = Dashboard(args.base, verify, *admin_cred)
        viewer = Dashboard(args.base, verify, *viewer_cred) if viewer_cred else None
        if viewer and viewer.user["role"] != "viewer":
            raise SystemExit("The viewer account must have the viewer role.")
        auth_checks(args.base, verify, admin, viewer, https)
        key_checks(args.base, verify, admin, servers)
        ingest_checks(args.base, verify, admin, servers)
        assessment_checks(args.base, verify, admin, viewer, servers, args.eval_wait)
        bruteforce_checks(args.base, verify, admin, servers, args.eval_wait)
        if args.skip_offline:
            record("Offline", "offline detection and recovery", "SKIP", "--skip-offline")
        else:
            offline_checks(args.base, verify, admin, servers, args.eval_wait)
    except Exception as exc:  # report, never hide, an aborted run
        record("Run", "script completed", "FAIL", f"{type(exc).__name__}: {exc}")
        traceback.print_exc()
    finally:
        if admin:
            for sid in servers:
                admin.delete(sid)
            admin.close()
        if viewer:
            viewer.close()
    path = write_report(Path(args.out), args.base)
    fails = sum(1 for r in RESULTS if r["status"] == "FAIL")
    print(f"\n{len(RESULTS)} checks, {fails} failed. Report: {path}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
