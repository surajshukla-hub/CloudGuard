"""Synthetic security assessments and authentication events for simulated agents.

Everything here is labelled: evidence carries "simulated": true, addresses come from the
IETF documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) that never
appear on the real Internet, and the server stores the data under a server registered as
simulated.
"""

import random
import uuid
from datetime import UTC, datetime, timedelta

from cloudguard_agent.security.checks import Check, build_assessment

SECURITY_PROFILES = ("hardened", "mixed", "weak")
EVENT_MODES = ("quiet", "normal", "bruteforce")
ATTACKER_IP = "203.0.113.50"

_SOCKETS = {
    "hardened": [("tcp", 22, "0.0.0.0"), ("tcp", 5432, "127.0.0.1"), ("udp", 53, "127.0.0.53")],
    "mixed": [("tcp", 22, "0.0.0.0"), ("tcp", 8080, "0.0.0.0"), ("tcp", 5432, "127.0.0.1")],
    "weak": [
        ("tcp", 22, "0.0.0.0"),
        ("tcp", 80, "0.0.0.0"),
        ("tcp", 3306, "0.0.0.0"),
        ("udp", 161, "0.0.0.0"),
    ],
}


def _sockets(profile: str) -> list[dict]:
    return [
        {
            "proto": p,
            "port": port,
            "address": a,
            "scope": "loopback" if a.startswith("127.") else "public",
        }
        for p, port, a in _SOCKETS[profile]
    ]


def simulated_checks(profile: str) -> list[Check]:
    if profile not in SECURITY_PROFILES:
        raise ValueError(f"unknown security profile {profile!r}")
    sim = {"simulated": True}
    fw = {
        "hardened": Check(
            "firewall",
            "passed",
            "ufw is active and denies incoming traffic by default (deny).",
            None,
            {**sim, "active": True, "default_incoming": "deny"},
        ),
        "mixed": Check(
            "firewall",
            "passed",
            "ufw is active and denies incoming traffic by default (deny).",
            None,
            {**sim, "active": True, "default_incoming": "deny"},
        ),
        "weak": Check(
            "firewall", "failed", "The ufw firewall is inactive.", None, {**sim, "active": False}
        ),
    }[profile]
    root = {
        "hardened": ("passed", "no", "Root login over SSH is disabled."),
        "mixed": (
            "warning",
            "prohibit-password",
            "Root can log in over SSH with keys (PermitRootLogin prohibit-password).",
        ),
        "weak": (
            "failed",
            "yes",
            "Root can log in over SSH with a password (PermitRootLogin yes).",
        ),
    }[profile]
    pw = {
        "hardened": ("passed", "no", "SSH password authentication is disabled."),
        "mixed": ("failed", "yes", "SSH password authentication is enabled."),
        "weak": ("failed", "yes", "SSH password authentication is enabled."),
    }[profile]
    perms_bad = profile == "weak"
    files = [
        {
            "path": "/etc/passwd",
            "mode": "0644",
            "owner": "root",
            "group": "root",
            "ok": True,
            "issue": None,
        },
        {
            "path": "/etc/shadow",
            "mode": "0644" if perms_bad else "0640",
            "owner": "root",
            "group": "shadow",
            "ok": not perms_bad,
            "issue": "mode 0644 exceeds 0640" if perms_bad else None,
        },
    ]
    if profile == "hardened":
        upd = Check(
            "security_updates",
            "passed",
            "No security updates pending.",
            None,
            {**sim, "pending_total": 2, "pending_security": 0, "package_lists_age_hours": 3.0},
        )
    elif profile == "mixed":
        upd = Check(
            "security_updates",
            "unknown",
            "Pending updates could not be determined: simulated apt failure.",
            "command_failed",
            sim,
        )
    else:
        upd = Check(
            "security_updates",
            "failed",
            "7 security update(s) pending (19 updates in total).",
            None,
            {**sim, "pending_total": 19, "pending_security": 7, "package_lists_age_hours": 70.0},
        )
    return [
        fw,
        Check("ssh_root_login", root[0], root[2], None, {**sim, "permitrootlogin": root[1]}),
        Check("ssh_password_auth", pw[0], pw[2], None, {**sim, "passwordauthentication": pw[1]}),
        Check(
            "listening_services",
            "unknown",
            "Listening sockets collected; evaluated by the server against the allowlist.",
            "no_policy",
            {**sim, "sockets": _sockets(profile)},
        ),
        Check(
            "file_permissions",
            "failed" if perms_bad else "passed",
            "1 sensitive file(s) have unsafe permissions: /etc/shadow: mode 0644 exceeds 0640"
            if perms_bad
            else "All 2 checked sensitive files have safe ownership and modes.",
            None,
            {**sim, "files": files},
        ),
        upd,
    ]


class SimulatedAssessor:
    def __init__(self, profile: str, agent_version: str) -> None:
        self.profile = profile
        self.agent_version = agent_version
        simulated_checks(profile)  # validate early

    def __call__(self) -> dict:
        return build_assessment(simulated_checks(self.profile), self.agent_version)


class SimulatedEvents:
    """read()/commit() compatible with JournalReader."""

    def __init__(self, mode: str, seed: int | None = None) -> None:
        if mode not in EVENT_MODES:
            raise ValueError(f"unknown event mode {mode!r}")
        self.mode = mode
        self.rng = random.Random(seed)
        self.last_error = None

    def _ev(self, kind: str, **kw) -> dict:
        ts = datetime.now(UTC) - timedelta(seconds=self.rng.uniform(0, 5))
        e = {
            "event_id": str(uuid.uuid4()),
            "occurred_at": ts.isoformat(),
            "kind": kind,
            "source_ip": None,
            "username": None,
            "user_valid": None,
            "auth_method": None,
            "target_user": None,
        }
        e.update(kw)
        return e

    def read(self) -> tuple[list[dict], None]:
        out: list[dict] = []
        if self.mode == "quiet":
            return out, None
        r = self.rng.random
        if r() < 0.15:
            out.append(
                self._ev(
                    "ssh_success",
                    source_ip="192.0.2.10",
                    username="simadmin",
                    user_valid=True,
                    auth_method="publickey",
                )
            )
        if r() < 0.10:
            out.append(self._ev("sudo_command", username="simadmin", target_user="root"))
        if r() < 0.20:  # background Internet noise, far below the alert threshold
            out.append(
                self._ev(
                    "ssh_failed",
                    source_ip=f"198.51.100.{self.rng.randint(1, 254)}",
                    user_valid=False,
                    auth_method="password",
                )
            )
        if self.mode == "bruteforce":
            for _ in range(3):
                valid = self.rng.random() < 0.4
                out.append(
                    self._ev(
                        "ssh_failed",
                        source_ip=ATTACKER_IP,
                        username="root" if valid else None,
                        user_valid=valid,
                        auth_method="password",
                    )
                )
        return out, None

    def commit(self, cursor: str | None) -> None:
        return None
