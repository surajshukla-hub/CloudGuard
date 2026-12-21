"""Ubuntu 24.04 LTS security posture checks.

Every check returns passed / warning / failed / unknown with a reason, a human summary
and structured evidence. Missing permissions, unsupported systems and command errors are
always "unknown": they are never reported as secure.
"""

import re
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime

from cloudguard_agent.security.host import Host

SUPPORTED = {("ubuntu", "24.04")}
APT_STALE_SECONDS = 48 * 3600


@dataclass
class Check:
    check_id: str
    status: str
    summary: str
    reason: str | None = None
    evidence: dict = field(default_factory=dict)
    check_version: int = 1

    def to_dict(self) -> dict:
        return asdict(self)


def _first_line(text: str, limit: int = 200) -> str:
    line = (text or "").strip().splitlines()[0] if (text or "").strip() else ""
    return line[:limit]


def _unknown(check_id: str, reason: str, summary: str, **evidence) -> Check:
    return Check(check_id, "unknown", summary, reason, evidence)


def os_release(host: Host) -> dict[str, str]:
    text = host.read_text("/etc/os-release") or host.read_text("/usr/lib/os-release") or ""
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


# ---- firewall -------------------------------------------------------------------


def parse_ufw_status(text: str) -> tuple[bool | None, str | None]:
    m = re.search(r"^Status:\s*(\w+)", text, re.M)
    active = None if not m else m.group(1).lower() == "active"
    d = re.search(r"^Default:\s*(\w+)\s*\(incoming\)", text, re.M)
    return active, (d.group(1).lower() if d else None)


def _kv_file(text: str | None) -> dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def check_firewall(host: Host) -> Check:
    cid = "firewall"
    res = host.run(["/usr/sbin/ufw", "status", "verbose"], privileged=True)
    if res.error == "not_installed":
        return _unknown(
            cid,
            "not_installed",
            "ufw is not installed; other firewalls (raw nftables/iptables) are not evaluated.",
        )
    if res.error is None and res.rc == 0:
        active, incoming = parse_ufw_status(res.stdout)
        ev = {"source": "ufw status verbose (live)", "active": active, "default_incoming": incoming}
        if active is None:
            return _unknown(cid, "command_failed", "Could not parse ufw status output.", **ev)
        if not active:
            return Check(cid, "failed", "The ufw firewall is inactive.", None, ev)
        if incoming in ("deny", "reject"):
            return Check(
                cid,
                "passed",
                f"ufw is active and denies incoming traffic by default ({incoming}).",
                None,
                ev,
            )
        return Check(
            cid,
            "warning",
            f"ufw is active but the default incoming policy is '{incoming}'.",
            None,
            ev,
        )

    # Live status unreadable (sudo rule missing): fall back to configuration, clearly labelled.
    conf = _kv_file(host.read_text("/etc/ufw/ufw.conf"))
    defaults = _kv_file(host.read_text("/etc/default/ufw"))
    svc = host.run(["/usr/bin/systemctl", "is-active", "ufw"])
    ev = {
        "source": "configuration (live ruleset not readable)",
        "enabled_in_config": conf.get("ENABLED"),
        "default_input_policy": defaults.get("DEFAULT_INPUT_POLICY"),
        "service_state": svc.stdout.strip() or None,
        "live_error": res.error or _first_line(res.stderr),
    }
    if conf.get("ENABLED", "").lower() == "no":
        return Check(
            cid,
            "failed",
            "ufw is disabled in its configuration (ENABLED=no).",
            "limited_evidence",
            ev,
        )
    if (
        conf.get("ENABLED", "").lower() == "yes"
        and svc.stdout.strip() == "active"
        and defaults.get("DEFAULT_INPUT_POLICY", "").upper() in ("DROP", "REJECT")
    ):
        return Check(
            cid,
            "warning",
            "ufw is enabled with a deny-by-default policy in its configuration, but "
            "the live ruleset could not be read to confirm it.",
            "limited_evidence",
            ev,
        )
    return _unknown(
        cid,
        res.error or "command_failed",
        "Firewall state could not be determined (ufw status needs the agent's sudo rule).",
        **ev,
    )


# ---- SSH --------------------------------------------------------------------------


def parse_sshd_t(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2:
            out.setdefault(parts[0].lower(), parts[1].strip())
    return out


SSH_NOTE = (
    "Effective configuration from 'sshd -T' for the default connection context; "
    "Match blocks for specific users or addresses are not evaluated."
)


def ssh_checks(host: Host) -> list[Check]:
    if not host.exists("/usr/sbin/sshd"):
        msg = "The OpenSSH server is not installed, so remote SSH login is not possible."
        return [
            Check("ssh_root_login", "passed", msg, None, {"sshd_installed": False}),
            Check("ssh_password_auth", "passed", msg, None, {"sshd_installed": False}),
        ]
    res = host.run(["/usr/sbin/sshd", "-T"], privileged=True)
    if res.error or res.rc != 0:
        reason = res.error if res.error in ("permission_denied", "timeout") else "command_failed"
        detail = _first_line(res.stderr) or res.error or f"exit code {res.rc}"
        summary = ("Effective SSH configuration could not be read: " + detail)[:400]
        return [
            _unknown("ssh_root_login", reason, summary),
            _unknown("ssh_password_auth", reason, summary),
        ]
    cfg = parse_sshd_t(res.stdout)
    root = cfg.get("permitrootlogin", "").lower()
    root_ev = {"permitrootlogin": root or None, "note": SSH_NOTE}
    if root == "no":
        root_check = Check(
            "ssh_root_login", "passed", "Root login over SSH is disabled.", None, root_ev
        )
    elif root in ("prohibit-password", "without-password", "forced-commands-only"):
        root_check = Check(
            "ssh_root_login",
            "warning",
            f"Root can log in over SSH with keys (PermitRootLogin {root}).",
            None,
            root_ev,
        )
    elif root == "yes":
        root_check = Check(
            "ssh_root_login",
            "failed",
            "Root can log in over SSH with a password (PermitRootLogin yes).",
            None,
            root_ev,
        )
    else:
        root_check = _unknown(
            "ssh_root_login",
            "command_failed",
            "PermitRootLogin not found in sshd -T output.",
            **root_ev,
        )

    pw = cfg.get("passwordauthentication", "").lower()
    kbd = cfg.get(
        "kbdinteractiveauthentication", cfg.get("challengeresponseauthentication", "")
    ).lower()
    pam = cfg.get("usepam", "").lower()
    pw_ev = {
        "passwordauthentication": pw or None,
        "kbdinteractiveauthentication": kbd or None,
        "usepam": pam or None,
        "note": SSH_NOTE,
    }
    if pw == "yes":
        pw_check = Check(
            "ssh_password_auth", "failed", "SSH password authentication is enabled.", None, pw_ev
        )
    elif pw == "no" and kbd == "yes" and pam == "yes":
        pw_check = Check(
            "ssh_password_auth",
            "warning",
            "PasswordAuthentication is off, but keyboard-interactive "
            "authentication through PAM can still accept passwords.",
            None,
            pw_ev,
        )
    elif pw == "no":
        pw_check = Check(
            "ssh_password_auth", "passed", "SSH password authentication is disabled.", None, pw_ev
        )
    else:
        pw_check = _unknown(
            "ssh_password_auth",
            "command_failed",
            "PasswordAuthentication not found in sshd -T output.",
            **pw_ev,
        )
    return [root_check, pw_check]


# ---- listening services ---------------------------------------------------------------


def check_listening(host: Host) -> Check:
    try:
        sockets = host.listening()
    except Exception as exc:  # noqa: BLE001 - reported as unknown, never as secure
        return _unknown(
            "listening_services", "command_failed", f"Could not list sockets: {type(exc).__name__}"
        )
    # The server evaluates exposure against the admin's allowlist and overrides this status.
    return Check(
        "listening_services",
        "unknown",
        "Listening sockets collected; evaluated by the server against the allowlist.",
        "no_policy",
        {"sockets": sockets},
    )


# ---- file permissions -------------------------------------------------------------------

# (path or glob, max permission bits, allowed groups, required)
FILE_RULES: list[tuple[str, int, tuple[str, ...], bool]] = [
    ("/etc/passwd", 0o644, ("root",), True),
    ("/etc/group", 0o644, ("root",), True),
    ("/etc/shadow", 0o640, ("root", "shadow"), True),
    ("/etc/gshadow", 0o640, ("root", "shadow"), True),
    ("/etc/sudoers", 0o440, ("root",), True),
    ("/etc/ssh/sshd_config", 0o644, ("root",), False),
    ("/etc/ssh/ssh_host_*_key", 0o600, ("root",), False),
]


def check_file_permissions(host: Host) -> Check:
    files, problems = [], []
    for pattern, max_mode, groups, required in FILE_RULES:
        paths = host.glob(pattern) if "*" in pattern else [pattern]
        for path in paths:
            st = host.stat(path)
            if st is None:
                if required:
                    problems.append(f"{path} is missing")
                    files.append({"path": path, "ok": False, "issue": "missing"})
                continue
            issues = []
            if st.mode & ~max_mode:
                issues.append(f"mode {st.mode:04o} exceeds {max_mode:04o}")
            if st.owner != "root":
                issues.append(f"owner is {st.owner}, expected root")
            if st.group not in groups:
                issues.append(f"group is {st.group}, expected {'/'.join(groups)}")
            files.append(
                {
                    "path": path,
                    "mode": f"{st.mode:04o}",
                    "owner": st.owner,
                    "group": st.group,
                    "ok": not issues,
                    "issue": "; ".join(issues) or None,
                }
            )
            if issues:
                problems.append(f"{path}: {'; '.join(issues)}")
    if problems:
        return Check(
            "file_permissions",
            "failed",
            f"{len(problems)} sensitive file(s) have unsafe permissions: "
            + "; ".join(problems)[:350],
            None,
            {"files": files},
        )
    return Check(
        "file_permissions",
        "passed",
        f"All {len(files)} checked sensitive files have safe ownership and modes.",
        None,
        {"files": files},
    )


# ---- security updates ---------------------------------------------------------------------


def parse_apt_check(stderr: str) -> tuple[int, int] | None:
    m = re.search(r"(\d+);(\d+)", stderr or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def parse_apt_simulation(stdout: str) -> tuple[int, int]:
    inst = [ln for ln in stdout.splitlines() if ln.startswith("Inst ")]
    return len(inst), sum(1 for ln in inst if "-security" in ln)


def check_security_updates(host: Host, now: float | None = None) -> Check:
    cid = "security_updates"
    now = now or time.time()
    res = host.run(["/usr/lib/update-notifier/apt-check"], timeout=120)
    counts = parse_apt_check(res.stderr) if res.error is None else None
    source = "apt-check"
    if counts is None:
        sim = host.run(
            ["/usr/bin/apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], timeout=120
        )
        if sim.error or sim.rc != 0:
            return _unknown(
                cid,
                sim.error if sim.error == "permission_denied" else "command_failed",
                "Pending updates could not be determined: "
                + (_first_line(sim.stderr) or sim.error or "apt-get failed"),
            )
        counts, source = parse_apt_simulation(sim.stdout), "apt-get -s upgrade"
    total, security = counts

    stamp = host.mtime("/var/lib/apt/periodic/update-success-stamp") or host.mtime(
        "/var/lib/apt/lists"
    )
    age_h = None if stamp is None else round((now - stamp) / 3600, 1)
    reboot = host.exists("/var/run/reboot-required")
    ev = {
        "source": source,
        "pending_total": total,
        "pending_security": security,
        "package_lists_age_hours": age_h,
        "reboot_required": reboot,
    }
    if security > 0:
        return Check(
            cid,
            "failed",
            f"{security} security update(s) pending ({total} updates in total).",
            None,
            ev,
        )
    if age_h is None or age_h * 3600 > APT_STALE_SECONDS:
        return Check(
            cid,
            "warning",
            "No pending security updates found, but the package lists are "
            f"{'of unknown age' if age_h is None else f'{age_h} h old'}; the result "
            "may be out of date.",
            "stale_data",
            ev,
        )
    if reboot:
        return Check(cid, "warning", "Updates are installed but a reboot is required.", None, ev)
    return Check(cid, "passed", "No security updates pending.", None, ev)


# ---- assessment ---------------------------------------------------------------------------

# Each check function and the check ids it produces.
ALL_CHECKS: list[tuple[Callable[[Host], list[Check] | Check], list[str]]] = [
    (check_firewall, ["firewall"]),
    (ssh_checks, ["ssh_root_login", "ssh_password_auth"]),
    (check_listening, ["listening_services"]),
    (check_file_permissions, ["file_permissions"]),
    (check_security_updates, ["security_updates"]),
]
ORDER = [
    "firewall",
    "ssh_root_login",
    "ssh_password_auth",
    "listening_services",
    "file_permissions",
    "security_updates",
]


def run_checks(host: Host) -> list[Check]:
    osr = os_release(host)
    distro = (osr.get("ID", "").lower(), osr.get("VERSION_ID", ""))
    if distro not in SUPPORTED:
        name = osr.get("PRETTY_NAME") or "this operating system"
        return [
            _unknown(
                c,
                "unsupported_os",
                f"Security checks support Ubuntu 24.04 LTS only; detected {name}.",
            )
            for c in ORDER
        ]
    results: list[Check] = []
    for fn, ids in ALL_CHECKS:
        try:
            out = fn(host)
        except Exception as exc:  # noqa: BLE001 - one broken check must not hide the others
            out = [
                _unknown(i, "command_failed", f"Check crashed: {type(exc).__name__}") for i in ids
            ]
        results.extend(out if isinstance(out, list) else [out])
    return sorted(results, key=lambda c: ORDER.index(c.check_id))


def build_assessment(checks: list[Check], agent_version: str) -> dict:
    return {
        "schema_version": 1,
        "agent_version": agent_version,
        "assessment_id": str(uuid.uuid4()),
        "collected_at": datetime.now(UTC).isoformat(),
        "results": [c.to_dict() for c in checks],
    }
