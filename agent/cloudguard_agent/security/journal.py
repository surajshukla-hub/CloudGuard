"""Authentication events from the systemd journal (Ubuntu 24.04).

Only sshd/sshd-session and sudo entries are read, and only a minimised structured
record leaves the host: never the raw log line, never a sudo command line, and never the
name typed for a non-existent account (it can be a mistyped password). Account names are
sent only when they exist on this host.

The read position is a journal cursor stored in the state directory and advanced only
after the server has accepted the events. Event ids derive from the cursor (uuid5), so a
re-read after a crash is deduplicated by the server.
"""

import json
import logging
import os
import re
import subprocess  # noqa: S404
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

log = logging.getLogger("cloudguard.agent")

EVENT_NS = uuid.UUID("6f1c6c2e-6a43-4b8e-9d1e-1f0c2b7c4a11")
IDENTIFIERS = ("sshd", "sshd-session", "sudo")
IP = r"(?P<ip>[0-9a-fA-F:.]+)"

FAILED_RE = re.compile(
    rf"^Failed (?P<method>[\w/-]+) for (?P<invalid>invalid user )?(?P<user>\S*) from {IP} port \d+"
)
ACCEPTED_RE = re.compile(rf"^Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from {IP} port \d+")
SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*)$")
SUDO_TARGET_RE = re.compile(r"USER=(?P<target>[^\s;]+)")


def parse_message(
    identifier: str, message: str, account_exists: Callable[[str], bool]
) -> dict | None:
    """Return a minimised event dict (without id/time) or None if not relevant."""

    def known(name: str | None) -> str | None:
        return name if name and account_exists(name) else None

    if identifier in ("sshd", "sshd-session"):
        m = FAILED_RE.match(message)
        if m:
            invalid = bool(m.group("invalid"))
            return {
                "kind": "ssh_failed",
                "source_ip": m.group("ip"),
                "username": None if invalid else known(m.group("user")),
                "user_valid": not invalid,
                "auth_method": m.group("method").lower(),
            }
        m = ACCEPTED_RE.match(message)
        if m:
            return {
                "kind": "ssh_success",
                "source_ip": m.group("ip"),
                "username": known(m.group("user")),
                "user_valid": True,
                "auth_method": m.group("method").lower(),
            }
        return None

    if identifier == "sudo":
        m = SUDO_RE.match(message)
        if not m or ("TTY=" not in m.group("rest") and "COMMAND=" not in m.group("rest")):
            return None
        rest = m.group("rest")
        t = SUDO_TARGET_RE.search(rest)
        base = {
            "source_ip": None,
            "username": known(m.group("user")),
            "target_user": known(t.group("target")) if t else None,
        }
        if "incorrect password attempt" in rest:
            return {"kind": "sudo_failed", **base}
        if "NOT in sudoers" in rest or "not allowed to execute" in rest:
            return {"kind": "sudo_denied", **base}
        if "a password is required" in rest:
            return None  # non-interactive "sudo -n" probe, not a login attempt
        if rest.startswith("TTY=") or rest.startswith("PWD="):
            return {"kind": "sudo_command", **base}  # command line deliberately dropped
    return None


def entry_to_event(
    entry: dict, account_exists: Callable[[str], bool], ignore_users: set[str]
) -> dict | None:
    msg = entry.get("MESSAGE")
    if isinstance(msg, list):  # journald encodes non-UTF-8 messages as byte arrays
        msg = bytes(msg).decode("utf-8", "replace")
    if not isinstance(msg, str):
        return None
    ev = parse_message(str(entry.get("SYSLOG_IDENTIFIER", "")), msg, account_exists)
    if ev is None:
        return None
    if ev["kind"].startswith("sudo") and ev.get("username") in ignore_users:
        return None  # the agent's own whitelisted sudo calls are not user activity
    try:
        ts = datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6, UTC)
        cursor = entry["__CURSOR"]
    except (KeyError, ValueError):
        return None
    ev.setdefault("target_user", None)
    return {"event_id": str(uuid.uuid5(EVENT_NS, cursor)), "occurred_at": ts.isoformat(), **ev}


class StateStore:
    def __init__(self, state_dir: str) -> None:
        self.path = Path(state_dir) / "state.json"

    def load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data))
        os.replace(tmp, self.path)


class JournalReader:
    def __init__(
        self,
        state: StateStore,
        account_exists: Callable[[str], bool],
        ignore_users: set[str],
        max_entries: int = 2000,
        initial_since: str = "1 hour ago",
        journalctl: str = "/usr/bin/journalctl",
    ) -> None:
        self.state = state
        self.account_exists = account_exists
        self.ignore_users = ignore_users
        self.max_entries = max_entries
        self.initial_since = initial_since
        self.journalctl = journalctl
        self.cursor: str | None = state.load().get("journal_cursor")
        self.last_error: str | None = None

    def _argv(self) -> list[str]:
        # No --quiet: it would hide the "insufficient permissions" warning we detect below.
        argv = [self.journalctl, "--output=json", "--no-pager"]
        argv += [f"SYSLOG_IDENTIFIER={i}" for i in IDENTIFIERS]
        if self.cursor:
            argv += ["--after-cursor", self.cursor]
        else:
            argv += ["--since", self.initial_since]
        return argv

    def read(self) -> tuple[list[dict], str | None]:
        """Read up to max_entries new entries. Returns (events, newest cursor read)."""
        try:
            proc = subprocess.Popen(  # noqa: S603
                self._argv(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
        except FileNotFoundError:
            self.last_error = "not_installed"
            return [], None
        events, cursor, n = [], None, 0
        assert proc.stdout is not None
        for line in proc.stdout:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            cursor = entry.get("__CURSOR", cursor)
            ev = entry_to_event(entry, self.account_exists, self.ignore_users)
            if ev:
                events.append(ev)
            n += 1
            if n >= self.max_entries:
                break
        if n >= self.max_entries:
            proc.kill()  # the rest is read on the next cycle, after the committed cursor
        _, err = proc.communicate()
        low = (err or "").lower()
        previous = self.last_error
        if "seek to cursor" in low:
            # Corrupt or foreign cursor (e.g. a restored state file): start over from the
            # initial window instead of reading nothing forever. Re-read events are
            # harmless because their ids derive from journal cursors.
            log.warning("stored journal cursor rejected; restarting from '%s'", self.initial_since)
            self.cursor = None
            data = self.state.load()
            data.pop("journal_cursor", None)
            self.state.save(data)
            self.last_error = "cursor_reset"
        elif (
            "insufficient permissions" in low
            or "no journal files were opened" in low
            or "not seeing messages from other users" in low
        ):
            self.last_error = "permission_denied"
        elif proc.returncode not in (0, -9) and n < self.max_entries:
            self.last_error = "command_failed"
        else:
            self.last_error = None
        if self.last_error != previous and self.last_error in (
            "permission_denied",
            "command_failed",
        ):
            log.warning(
                "journal not readable (%s); the agent user needs the adm and "
                "systemd-journal groups",
                self.last_error,
            )
        elif previous and self.last_error is None:
            log.info("journal readable again")
        return events, cursor

    def commit(self, cursor: str | None) -> None:
        """Persist the read position once the server has accepted the events."""
        if cursor:
            self.cursor = cursor
            data = self.state.load()
            data["journal_cursor"] = cursor
            self.state.save(data)
