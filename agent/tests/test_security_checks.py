"""Batch 2 security checks against a fake host (fixtures modelled on Ubuntu 24.04 output)."""

import pytest

from cloudguard_agent.security import checks as C
from cloudguard_agent.security.host import PRIVILEGED, CmdResult, FileStat, Host

UBUNTU = 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n'
UFW_ACTIVE = (
    "Status: active\nLogging: on (low)\n"
    "Default: deny (incoming), allow (outgoing), disabled (routed)\n"
)
SSHD_T = (
    "port 22\npermitrootlogin no\npasswordauthentication no\n"
    "kbdinteractiveauthentication no\nusepam yes\n"
)
SUDO_DENIED = CmdResult(1, "", "sudo: a password is required\n", "permission_denied")
GOOD_FILES = {
    "/etc/passwd": FileStat(0o644, "root", "root"),
    "/etc/group": FileStat(0o644, "root", "root"),
    "/etc/shadow": FileStat(0o640, "root", "shadow"),
    "/etc/gshadow": FileStat(0o640, "root", "shadow"),
    "/etc/sudoers": FileStat(0o440, "root", "root"),
    "/etc/ssh/sshd_config": FileStat(0o644, "root", "root"),
    "/etc/ssh/ssh_host_ed25519_key": FileStat(0o600, "root", "root"),
}


class FakeHost(Host):
    def __init__(self, **kw):
        self.files = {"/etc/os-release": UBUNTU, **kw.pop("files", {})}
        self.cmds: dict[tuple, CmdResult] = {
            ("/usr/sbin/ufw", "status", "verbose"): CmdResult(0, UFW_ACTIVE, ""),
            ("/usr/sbin/sshd", "-T"): CmdResult(0, SSHD_T, ""),
            ("/usr/lib/update-notifier/apt-check",): CmdResult(0, "", "3;0"),
        }
        self.cmds.update(kw.pop("cmds", {}))
        self.stats = dict(GOOD_FILES)
        self.stats.update(kw.pop("stats", {}))
        self.present = {"/usr/sbin/sshd"} | set(kw.pop("present", set()))
        self.absent = set(kw.pop("absent", set()))
        self.mtimes = {"/var/lib/apt/periodic/update-success-stamp": 1_000_000.0}
        self.mtimes.update(kw.pop("mtimes", {}))
        self.sockets = kw.pop("sockets", [])
        self.calls: list[tuple] = []

    def run(self, argv, privileged=False, timeout=30):
        self.calls.append((tuple(argv), privileged))
        if privileged:
            assert tuple(argv) in PRIVILEGED
        return self.cmds.get(tuple(argv), CmdResult(127, "", "", "not_installed"))

    def read_text(self, path):
        return self.files.get(path)

    def exists(self, path):
        return (path in self.present or path in self.files) and path not in self.absent

    def mtime(self, path):
        return self.mtimes.get(path)

    def stat(self, path):
        return self.stats.get(path)

    def glob(self, pattern):
        prefix = pattern.split("*")[0]
        return sorted(p for p in self.stats if p.startswith(prefix) and p.endswith("_key"))

    def listening(self):
        return self.sockets

    def account_exists(self, name):
        return name in {"root", "alice"}


NOW = 1_000_000.0 + 3600


def by_id(results):
    return {r.check_id: r for r in results}


def test_hardened_host_all_pass():
    res = by_id(C.run_checks(FakeHost()))
    assert list(res) == C.ORDER
    for cid in ("firewall", "ssh_root_login", "ssh_password_auth", "file_permissions"):
        assert res[cid].status == "passed", (cid, res[cid].summary)
    # listening status is decided by the server; agent only reports evidence
    assert res["listening_services"].status == "unknown"
    assert "sockets" in res["listening_services"].evidence


def test_unsupported_os_is_unknown_never_passed():
    host = FakeHost(
        files={"/etc/os-release": 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n'}
    )
    res = C.run_checks(host)
    assert {r.status for r in res} == {"unknown"}
    assert {r.reason for r in res} == {"unsupported_os"}
    assert host.calls == []  # nothing executed on unsupported systems


@pytest.mark.parametrize(
    "out,status",
    [
        ("Status: inactive\n", "failed"),
        ("Status: active\nDefault: allow (incoming), allow (outgoing)\n", "warning"),
        ("Status: active\nDefault: reject (incoming), allow (outgoing)\n", "passed"),
        ("garbage", "unknown"),
    ],
)
def test_firewall_live(out, status):
    host = FakeHost(cmds={("/usr/sbin/ufw", "status", "verbose"): CmdResult(0, out, "")})
    assert C.check_firewall(host).status == status


def test_firewall_not_installed():
    host = FakeHost(
        cmds={("/usr/sbin/ufw", "status", "verbose"): CmdResult(127, "", "", "not_installed")}
    )
    r = C.check_firewall(host)
    assert (r.status, r.reason) == ("unknown", "not_installed")


def test_firewall_without_sudo_falls_back_to_labelled_config():
    base = {("/usr/sbin/ufw", "status", "verbose"): SUDO_DENIED}
    enabled = FakeHost(
        cmds={**base, ("/usr/bin/systemctl", "is-active", "ufw"): CmdResult(0, "active\n", "")},
        files={
            "/etc/ufw/ufw.conf": "ENABLED=yes\n",
            "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\n',
        },
    )
    r = C.check_firewall(enabled)
    assert (r.status, r.reason) == ("warning", "limited_evidence")
    assert "configuration" in r.evidence["source"]
    disabled = FakeHost(cmds=base, files={"/etc/ufw/ufw.conf": "ENABLED=no\n"})
    assert C.check_firewall(disabled).status == "failed"
    nothing = FakeHost(cmds=base)
    r = C.check_firewall(nothing)
    assert (r.status, r.reason) == ("unknown", "permission_denied")


@pytest.mark.parametrize(
    "value,status",
    [
        ("no", "passed"),
        ("prohibit-password", "warning"),
        ("without-password", "warning"),
        ("forced-commands-only", "warning"),
        ("yes", "failed"),
    ],
)
def test_root_login(value, status):
    out = SSHD_T.replace("permitrootlogin no", f"permitrootlogin {value}")
    host = FakeHost(cmds={("/usr/sbin/sshd", "-T"): CmdResult(0, out, "")})
    assert by_id(C.ssh_checks(host))["ssh_root_login"].status == status


def test_password_auth_variants():
    def run(text):
        h = FakeHost(cmds={("/usr/sbin/sshd", "-T"): CmdResult(0, text, "")})
        return by_id(C.ssh_checks(h))["ssh_password_auth"]

    assert (
        run(SSHD_T.replace("passwordauthentication no", "passwordauthentication yes")).status
        == "failed"
    )
    kbd = run(SSHD_T.replace("kbdinteractiveauthentication no", "kbdinteractiveauthentication yes"))
    assert kbd.status == "warning" and "PAM" in kbd.summary
    assert run(SSHD_T).status == "passed"


def test_ssh_permission_and_errors_are_unknown():
    denied = FakeHost(cmds={("/usr/sbin/sshd", "-T"): SUDO_DENIED})
    assert {(r.status, r.reason) for r in C.ssh_checks(denied)} == {
        ("unknown", "permission_denied")
    }
    broken = FakeHost(
        cmds={
            ("/usr/sbin/sshd", "-T"): CmdResult(
                255, "", "Missing privilege separation directory: /run/sshd\n"
            )
        }
    )
    r = C.ssh_checks(broken)[0]
    assert r.status == "unknown" and "privilege separation" in r.summary


def test_ssh_not_installed_means_no_remote_login():
    host = FakeHost(absent={"/usr/sbin/sshd"})
    assert {r.status for r in C.ssh_checks(host)} == {"passed"}


def test_file_permissions_detects_problems():
    host = FakeHost(
        stats={
            "/etc/shadow": FileStat(0o644, "root", "shadow"),
            "/etc/sudoers": FileStat(0o440, "alice", "root"),
            "/etc/ssh/ssh_host_rsa_key": FileStat(0o644, "root", "root"),
        }
    )
    r = C.check_file_permissions(host)
    assert r.status == "failed"
    bad = {f["path"] for f in r.evidence["files"] if not f["ok"]}
    assert bad == {"/etc/shadow", "/etc/sudoers", "/etc/ssh/ssh_host_rsa_key"}
    missing = FakeHost()
    del missing.stats["/etc/passwd"]
    assert C.check_file_permissions(missing).status == "failed"


def test_security_updates():
    assert C.check_security_updates(FakeHost(), now=NOW).status == "passed"
    pending = FakeHost(cmds={("/usr/lib/update-notifier/apt-check",): CmdResult(0, "", "9;4")})
    r = C.check_security_updates(pending, now=NOW)
    assert r.status == "failed" and r.evidence["pending_security"] == 4
    stale = C.check_security_updates(FakeHost(), now=NOW + 3 * 86400)
    assert (stale.status, stale.reason) == ("warning", "stale_data")
    reboot = C.check_security_updates(FakeHost(present={"/var/run/reboot-required"}), now=NOW)
    assert reboot.status == "warning" and reboot.evidence["reboot_required"] is True


def test_security_updates_fallback_and_failure():
    sim_out = (
        "Inst libssl3 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security"
        " [amd64])\nInst vim [2:9.1] (2:9.1.1 Ubuntu:24.04/noble-updates [amd64])\n"
    )
    host = FakeHost(
        cmds={
            ("/usr/lib/update-notifier/apt-check",): CmdResult(127, "", "", "not_installed"),
            ("/usr/bin/apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"): CmdResult(
                0, sim_out, ""
            ),
        }
    )
    r = C.check_security_updates(host, now=NOW)
    assert r.status == "failed" and r.evidence["source"] == "apt-get -s upgrade"
    assert (r.evidence["pending_total"], r.evidence["pending_security"]) == (2, 1)
    none = FakeHost(
        cmds={("/usr/lib/update-notifier/apt-check",): CmdResult(127, "", "", "not_installed")}
    )
    assert C.check_security_updates(none, now=NOW).status == "unknown"


def test_a_crashing_check_does_not_hide_others(monkeypatch):
    def boom(host):
        raise RuntimeError("x")

    monkeypatch.setattr(C, "ALL_CHECKS", [(boom, ["firewall"]), *C.ALL_CHECKS[1:]])
    res = by_id(C.run_checks(FakeHost()))
    assert res["firewall"].status == "unknown" and res["ssh_root_login"].status == "passed"


def test_privileged_commands_are_whitelisted_only():
    with pytest.raises(ValueError):
        Host().run(["/bin/sh", "-c", "id"], privileged=True)
    assert PRIVILEGED == {("/usr/sbin/sshd", "-T"), ("/usr/sbin/ufw", "status", "verbose")}


def test_sudoers_file_matches_whitelist():
    from pathlib import Path

    text = (Path(__file__).parents[1] / "packaging" / "sudoers.cloudguard-agent").read_text()
    rule = next(ln for ln in text.splitlines() if ln.startswith("cloudguard "))
    cmds = {tuple(c.strip().split()) for c in rule.split("NOPASSWD:")[1].split(",")}
    assert cmds == PRIVILEGED


def test_assessment_payload_shape():
    p = C.build_assessment(C.run_checks(FakeHost()), "0.2.0")
    assert p["schema_version"] == 1 and len(p["results"]) == 6
    assert set(p["results"][0]) == {
        "check_id",
        "status",
        "summary",
        "reason",
        "evidence",
        "check_version",
    }
