"""Server-side evaluation of the listening-services check against the admin's allowlist.

The agent reports which sockets are listening (evidence); whether they are expected is
a policy decision that lives on the server, so the status is computed here.
"""

import re
from dataclasses import dataclass

CHECK_IDS = (
    "firewall",
    "ssh_root_login",
    "ssh_password_auth",
    "listening_services",
    "file_permissions",
    "security_updates",
)
LISTENING_CHECK = "listening_services"

CHECK_TITLES = {
    "firewall": "Host firewall",
    "ssh_root_login": "SSH root login",
    "ssh_password_auth": "SSH password authentication",
    "listening_services": "Exposed listening services",
    "file_permissions": "Sensitive file permissions",
    "security_updates": "Security updates",
}

ENTRY_RE = re.compile(r"^(tcp|udp)/(\d{1,5})$")
MAX_ALLOWLIST = 100


class AllowlistError(ValueError):
    pass


def normalise_allowlist(entries: list[str]) -> list[str]:
    out: set[str] = set()
    if len(entries) > MAX_ALLOWLIST:
        raise AllowlistError(f"At most {MAX_ALLOWLIST} entries.")
    for raw in entries:
        e = raw.strip().lower()
        m = ENTRY_RE.match(e)
        if not m or not 1 <= int(m.group(2)) <= 65535:
            raise AllowlistError(f"Invalid entry {raw!r}: use protocol/port, e.g. tcp/22.")
        out.add(f"{m.group(1)}/{int(m.group(2))}")
    return sorted(out, key=lambda x: (x.split("/")[0], int(x.split("/")[1])))


@dataclass(frozen=True)
class Evaluation:
    status: str
    reason: str | None
    summary: str


def evaluate_listening(evidence: dict, allowlist: list[str] | None) -> Evaluation:
    """Loopback-only sockets are ignored; every other listener must be allowlisted."""
    sockets = evidence.get("sockets")
    if not isinstance(sockets, list):
        return Evaluation(
            "unknown", "command_failed", "The agent did not report listening sockets."
        )
    exposed = sorted(
        {
            f"{s.get('proto')}/{s.get('port')}"
            for s in sockets
            if isinstance(s, dict) and s.get("scope") != "loopback"
        },
        key=lambda x: (x.split("/")[0], int(x.split("/")[1]) if x.split("/")[1].isdigit() else 0),
    )
    if allowlist is None:
        listed = ", ".join(exposed) if exposed else "none"
        return Evaluation(
            "warning",
            "no_policy",
            f"No service allowlist configured for this server. Exposed services: {listed}.",
        )
    unexpected = [e for e in exposed if e not in set(allowlist)]
    if unexpected:
        return Evaluation(
            "failed",
            None,
            f"Unexpected exposed services: {', '.join(unexpected)} (not in the allowlist).",
        )
    return Evaluation(
        "passed",
        None,
        f"All {len(exposed)} exposed service(s) are allowlisted."
        if exposed
        else "No services are exposed beyond loopback.",
    )
