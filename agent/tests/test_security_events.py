"""Batch 2: journal parsing, privacy minimisation, cursor handling, delivery, simulator."""

import json
import stat

import httpx
import pytest

from cloudguard_agent.client import ApiClient
from cloudguard_agent.config import AgentConfig
from cloudguard_agent.runner import Runner
from cloudguard_agent.security.journal import (
    JournalReader,
    StateStore,
    entry_to_event,
    parse_message,
)
from cloudguard_agent.security.simulated import (
    ATTACKER_IP,
    SimulatedAssessor,
    SimulatedEvents,
    simulated_checks,
)
from cloudguard_agent.simulate import SimulatedSource

KEY = "cgk_abcdef0123_" + "s" * 43


def exists(name):
    return name in {"root", "alice", "cloudguard"}


@pytest.mark.parametrize(
    "ident,msg,expected",
    [
        (
            "sshd",
            "Failed password for invalid user Summer2024! from 203.0.113.5 port 51234 ssh2",
            {
                "kind": "ssh_failed",
                "username": None,
                "user_valid": False,
                "source_ip": "203.0.113.5",
                "auth_method": "password",
            },
        ),
        (
            "sshd-session",
            "Failed password for root from 198.51.100.2 port 4242 ssh2",
            {"kind": "ssh_failed", "username": "root", "user_valid": True},
        ),
        (
            "sshd",
            "Failed publickey for alice from 2001:db8::1 port 22 ssh2",
            {
                "kind": "ssh_failed",
                "username": "alice",
                "source_ip": "2001:db8::1",
                "auth_method": "publickey",
            },
        ),
        (
            "sshd",
            "Failed password for invalid user  from 203.0.113.5 port 1 ssh2",
            {"kind": "ssh_failed", "username": None},
        ),
        (
            "sshd",
            "Accepted publickey for alice from 192.0.2.10 port 50000 ssh2: ED25519 SHA256:abc",
            {"kind": "ssh_success", "username": "alice", "auth_method": "publickey"},
        ),
        (
            "sudo",
            "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/x",
            {"kind": "sudo_command", "username": "alice", "target_user": "root", "source_ip": None},
        ),
        (
            "sudo",
            "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; USER=root ;"
            " COMMAND=/usr/bin/id",
            {"kind": "sudo_failed", "username": "alice"},
        ),
        # captured from sudo 1.9.15p5 on Ubuntu 24.04 without a terminal (no TTY= field)
        (
            "sudo",
            "    root : PWD=/home/claude ; USER=alice ; COMMAND=/usr/bin/id",
            {"kind": "sudo_command", "username": "root", "target_user": "alice"},
        ),
        (
            "sudo",
            "mallory : user NOT in sudoers ; TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh",
            {"kind": "sudo_denied", "username": None},
        ),  # account does not exist on host
    ],
)
def test_parse_relevant_messages(ident, msg, expected):
    ev = parse_message(ident, msg, exists)
    assert ev is not None
    assert {k: ev.get(k) for k in expected} == expected


@pytest.mark.parametrize(
    "ident,msg",
    [
        ("sshd", "Connection closed by 203.0.113.5 port 4444 [preauth]"),
        ("sshd", "pam_unix(sshd:session): session opened for user alice(uid=1000)"),
        ("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"),
        (
            "sudo",
            "cloudguard : a password is required ; TTY=unknown ; PWD=/ ; USER=root ; "
            "COMMAND=/usr/sbin/sshd -T",
        ),
        ("cron", "Failed password for root from 1.2.3.4 port 1 ssh2"),
        # captured from OpenSSH 9.6p1 on Ubuntu 24.04: one per connection, not per attempt
        ("sshd", "Invalid user Summer2024! from 127.0.0.1 port 49084"),
        ("sshd", "Connection closed by invalid user Summer2024! 127.0.0.1 port 49084 [preauth]"),
        ("sudo", "pam_limits(sudo:session): Could not set limit for 'nofile' to soft=1024"),
    ],
)
def test_irrelevant_messages_ignored(ident, msg):
    assert parse_message(ident, msg, exists) is None


def test_no_command_lines_or_raw_text_leave_the_host():
    ev = parse_message(
        "sudo",
        "alice : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/mysql -psecretpass",
        exists,
    )
    assert "secretpass" not in json.dumps(ev) and "COMMAND" not in json.dumps(ev)


def entry(msg, ident="sshd", cursor="s=1;i=1", ts=1766232000000000):
    return {
        "MESSAGE": msg,
        "SYSLOG_IDENTIFIER": ident,
        "__CURSOR": cursor,
        "__REALTIME_TIMESTAMP": str(ts),
    }


def test_event_id_is_deterministic_per_cursor():
    msg = "Failed password for root from 198.51.100.2 port 1 ssh2"
    a = entry_to_event(entry(msg), exists, set())
    b = entry_to_event(entry(msg), exists, set())
    c = entry_to_event(entry(msg, cursor="s=1;i=2"), exists, set())
    assert a["event_id"] == b["event_id"] != c["event_id"]
    assert a["occurred_at"].startswith("2025-12-20T12:00:00")


def test_agent_own_sudo_calls_ignored_and_byte_messages_decoded():
    own = entry(
        "cloudguard : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/usr/sbin/sshd -T", ident="sudo"
    )
    assert entry_to_event(own, exists, {"cloudguard"}) is None
    raw = entry(list(b"Failed password for root from 198.51.100.2 port 1 ssh2"))
    assert entry_to_event(raw, exists, set())["kind"] == "ssh_failed"


def test_journal_reader_uses_cursor_and_commits(tmp_path):
    fake = tmp_path / "journalctl"
    lines = [
        entry("Failed password for root from 198.51.100.2 port 1 ssh2", cursor="c1"),
        entry("Accepted publickey for alice from 192.0.2.1 port 2 ssh2", cursor="c2"),
        entry("unrelated", cursor="c3"),
    ]
    log = tmp_path / "argv.log"
    fake.write_text(
        '#!/bin/sh\necho "$@" >> '
        + str(log)
        + "\ncat <<'EOF'\n"
        + "\n".join(json.dumps(x) for x in lines)
        + "\nEOF\n"
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    store = StateStore(str(tmp_path / "state"))
    r = JournalReader(store, exists, set(), journalctl=str(fake))
    events, cursor = r.read()
    assert [e["kind"] for e in events] == ["ssh_failed", "ssh_success"] and cursor == "c3"
    assert "--since" in log.read_text()
    r.commit(cursor)
    assert store.load() == {"journal_cursor": "c3"}
    r2 = JournalReader(store, exists, set(), journalctl=str(fake))
    r2.read()
    assert "--after-cursor c3" in log.read_text().splitlines()[-1]


# ---- delivery through the runner --------------------------------------------------


class Server:
    def __init__(self):
        self.down = False
        self.paths: list[str] = []
        self.events: list[dict] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        self.paths.append(request.url.path)
        body = json.loads(request.content)
        if request.url.path.endswith("/events"):
            self.events.extend(body["events"])
        return httpx.Response(200, json={"accepted": 1, "duplicates": 0, "rejected": 0})


class FakeEvents:
    def __init__(self):
        self.last_error = None
        self.committed = []
        self.n = 0

    def read(self):
        self.n += 1
        return [{"event_id": f"e{self.n}"}], f"cursor{self.n}"

    def commit(self, cursor):
        self.committed.append(cursor)


def make(server, assessor=None, events=None):
    now = [0.0]
    cfg = AgentConfig(server_url="http://127.0.0.1:8000", api_key=KEY).validate()
    r = Runner(
        "t",
        ApiClient(cfg, transport=httpx.MockTransport(server)),
        SimulatedSource("normal", seed=1),
        {"hostname": "h"},
        30,
        10,
        10,
        clock=lambda: now[0],
        assessor=assessor,
        assessment_interval=900,
        events=events,
    )
    return r, now


def test_assessment_sent_on_start_and_then_on_interval():
    server = Server()
    calls = []
    r, now = make(server, assessor=lambda: calls.append(1) or {"x": len(calls)})
    r.tick()
    now[0] += 30
    r.tick()
    assert len(calls) == 1 and server.paths.count("/api/v1/ingest/assessments") == 1
    now[0] += 900
    r.tick()
    assert len(calls) == 2


def test_cursor_committed_only_after_delivery():
    server, ev = Server(), FakeEvents()
    r, now = make(server, events=ev)
    server.down = True
    r.tick()
    now[0] += 200
    r.tick()
    assert ev.committed == [] and len(r.event_buffer) == 2
    server.down = False
    now[0] += 200
    r.tick()
    assert [e["event_id"] for e in server.events] == ["e1", "e2", "e3"]
    assert ev.committed == ["cursor3"]


def test_newest_assessment_replaces_undelivered_one():
    server = Server()
    seq = iter(range(10))
    r, now = make(server, assessor=lambda: {"n": next(seq)})
    server.down = True
    r.tick()
    now[0] += 901
    r.tick()
    assert r.pending_assessment == {"n": 1}


# ---- simulator ---------------------------------------------------------------------


def test_simulated_profiles_are_labelled():
    for profile in ("hardened", "mixed", "weak"):
        checks = simulated_checks(profile)
        assert len(checks) == 6 and all(c.evidence.get("simulated") for c in checks)
    statuses = {c.check_id: c.status for c in simulated_checks("weak")}
    assert statuses["firewall"] == "failed" and statuses["file_permissions"] == "failed"
    assert SimulatedAssessor("mixed", "0.2.0")()["results"][0]["check_id"] == "firewall"
    with pytest.raises(ValueError):
        simulated_checks("paranoid")


def test_simulated_bruteforce_uses_documentation_ip():
    src = SimulatedEvents("bruteforce", seed=2)
    evs = [e for _ in range(3) for e in src.read()[0]]
    attacks = [e for e in evs if e["source_ip"] == ATTACKER_IP]
    assert len(attacks) == 9 and all(e["kind"] == "ssh_failed" for e in attacks)
    assert all(e["username"] in (None, "root") for e in attacks)
    assert SimulatedEvents("quiet").read() == ([], None)


def _fake_journalctl(tmp_path, body: str):
    fake = tmp_path / "journalctl"
    fake.write_text("#!/bin/sh\n" + body)
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    return str(fake)


def test_corrupt_cursor_is_reset_instead_of_wedging(tmp_path):
    store = StateStore(str(tmp_path / "state"))
    store.save({"journal_cursor": "garbage"})
    fake = _fake_journalctl(
        tmp_path,
        'case "$*" in *after-cursor*) echo "Failed to seek to cursor: Invalid argument" >&2; '
        "exit 1;; esac\nexit 0\n",
    )
    r = JournalReader(store, exists, set(), journalctl=fake)
    assert r.read() == ([], None)
    assert r.cursor is None and "journal_cursor" not in store.load()
    assert r.read() == ([], None) and r.last_error is None  # next read uses --since


def test_permission_warning_detected_and_logged_once(tmp_path, caplog):
    fake = _fake_journalctl(
        tmp_path,
        'echo "Hint: You are currently not seeing messages from other users and the system." '
        ">&2\nexit 0\n",
    )
    r = JournalReader(StateStore(str(tmp_path / "s")), exists, set(), journalctl=fake)
    with caplog.at_level("WARNING"):
        r.read()
        r.read()
    assert r.last_error == "permission_denied"
    assert caplog.text.count("journal not readable") == 1
