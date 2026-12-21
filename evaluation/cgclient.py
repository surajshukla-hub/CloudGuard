"""Shared helpers for the CloudGuard evaluation and verification scripts.

Only the public HTTP API is used (no database access), so the scripts work against a
local development server (http://127.0.0.1:8000) or the Docker deployment through Caddy
(https://caddy or https://localhost:8443) with certificate verification always enabled.
"""

from __future__ import annotations

import getpass
import os
import secrets
import ssl
import time
import uuid
from datetime import UTC, datetime, timedelta

import httpx

DEFAULT_CA = "/caddy-data/caddy/pki/authorities/local/root.crt"


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(dt: datetime) -> str:
    return dt.isoformat()


def tls_verify(ca_cert: str | None):
    """System trust by default; a specific CA when given. Never disabled."""
    if ca_cert:
        return ssl.create_default_context(cafile=ca_cert)
    return True


def credentials(prefix: str, label: str, required: bool = True) -> tuple[str, str] | None:
    """Read username/password from env (CG_<PREFIX>_USER/_PASSWORD) or prompt."""
    user = os.environ.get(f"CG_{prefix}_USER")
    password = os.environ.get(f"CG_{prefix}_PASSWORD")
    if user and password:
        return user, password
    if not os.isatty(0):
        if required:
            raise SystemExit(f"Set CG_{prefix}_USER and CG_{prefix}_PASSWORD (no TTY to prompt).")
        return None
    user = input(f"{label} username{'' if required else ' (Enter to skip)'}: ").strip()
    if not user:
        if required:
            raise SystemExit("A username is required.")
        return None
    return user, getpass.getpass(f"{label} password: ")


class Dashboard:
    """A logged-in dashboard session (cookie + CSRF token)."""

    def __init__(self, base: str, verify, username: str, password: str) -> None:
        self.http = httpx.Client(base_url=base, verify=verify, timeout=20, trust_env=False)
        r = self.http.post("/api/v1/auth/login", json={"username": username, "password": password})
        r.raise_for_status()
        self.login_response = r
        self.csrf = r.json()["csrf_token"]
        self.user = r.json()["user"]

    def get(self, path: str, **kw) -> httpx.Response:
        return self.http.get(f"/api/v1{path}", **kw)

    def send(self, method: str, path: str, json=None, csrf: bool = True) -> httpx.Response:
        headers = {"X-CSRF-Token": self.csrf} if csrf else {}
        return self.http.request(method, f"/api/v1{path}", json=json, headers=headers)

    def register(self, name: str, simulated: bool = True) -> tuple[str, str]:
        r = self.send(
            "POST",
            "/servers",
            {"name": name, "is_simulated": simulated, "description": "Created by evaluation script"},
        )
        r.raise_for_status()
        return r.json()["server"]["id"], r.json()["api_key"]

    def delete(self, server_id: str) -> None:
        self.send("DELETE", f"/servers/{server_id}")

    def alerts(self, server_id: str, status: str = "all") -> list[dict]:
        r = self.get(f"/alerts?status={status}&server_id={server_id}&limit=200")
        r.raise_for_status()
        return r.json()

    def wait_alert(
        self,
        server_id: str,
        rule_key: str,
        timeout: float,
        status: str = "active",
        subject: str | None = None,
        poll: float = 2.0,
    ) -> dict | None:
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for a in self.alerts(server_id, status):
                if a["rule_key"] == rule_key and (subject is None or a["subject"] == subject):
                    return a
            time.sleep(poll)
        return None

    def close(self) -> None:
        self.http.close()


class Agent:
    """Minimal agent client speaking the ingest API (same payloads as cloudguard-agent)."""

    def __init__(self, base: str, verify, key: str) -> None:
        self.http = httpx.Client(
            base_url=base,
            verify=verify,
            timeout=20,
            trust_env=False,
            headers={"Authorization": f"Bearer {key}"},
        )

    def post(self, path: str, payload: dict) -> httpx.Response:
        return self.http.post(f"/api/v1/ingest/{path}", json=payload)

    def metrics(self, *samples: dict) -> httpx.Response:
        return self.post(
            "metrics",
            {
                "schema_version": 1,
                "agent_version": "eval",
                "host": {
                    "hostname": "eval-sim",
                    "os_name": "Ubuntu (simulated)",
                    "os_version": "24.04",
                    "kernel": "simulated",
                },
                "samples": list(samples),
            },
        )

    def events(self, *events: dict) -> httpx.Response:
        return self.post("events", {"schema_version": 1, "agent_version": "eval", "events": list(events)})

    def assessment(
        self, results: list[dict], collected_at: datetime | None = None, assessment_id: str | None = None
    ) -> httpx.Response:
        return self.post(
            "assessments",
            {
                "schema_version": 1,
                "agent_version": "eval",
                "assessment_id": assessment_id or str(uuid.uuid4()),
                "collected_at": iso(collected_at or utcnow()),
                "results": results,
            },
        )

    def close(self) -> None:
        self.http.close()


def sample(at: datetime | None = None, cpu: float = 20.0, mem: float = 40.0, disk: float = 50.0) -> dict:
    return {
        "sample_id": str(uuid.uuid4()),
        "collected_at": iso(at or utcnow()),
        "cpu_pct": cpu,
        "mem_pct": mem,
        "disk_root_pct": disk,
        "net_rx_bps": 1500.0,
        "net_tx_bps": 900.0,
        "uptime_s": 86400,
    }


def ssh_failure(ip: str, at: datetime | None = None, event_id: str | None = None) -> dict:
    return {
        "event_id": event_id or str(uuid.uuid4()),
        "occurred_at": iso(at or utcnow()),
        "kind": "ssh_failed",
        "source_ip": ip,
        "username": None,
        "user_valid": False,
        "auth_method": "password",
    }


def check(check_id: str, status: str, reason: str | None = None) -> dict:
    return {
        "check_id": check_id,
        "check_version": 1,
        "status": status,
        "reason": reason,
        "summary": f"evaluation: {check_id} {status}",
        "evidence": {"simulated": True},
    }


def unique(prefix: str) -> str:
    return f"{prefix}-{secrets.token_hex(3)}"


def percentile(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def ago(seconds: float) -> datetime:
    return utcnow() - timedelta(seconds=seconds)
