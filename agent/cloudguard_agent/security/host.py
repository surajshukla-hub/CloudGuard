"""Access to the local system for security checks.

All command execution goes through `Host.run`: fixed argument vectors, no shell, a
timeout, and `sudo -n` only for the commands that `PRIVILEGED` names (exactly the ones
the installer whitelists in /etc/sudoers.d/cloudguard-agent). Tests replace Host with a fake.
"""

import glob
import grp
import ipaddress
import os
import pwd
import socket
import subprocess  # noqa: S404 - fixed argv lists only, never shell=True
from dataclasses import dataclass
from pathlib import Path

import psutil

# Commands allowed to run through sudo. Must match packaging/sudoers.cloudguard-agent.
PRIVILEGED = {
    ("/usr/sbin/sshd", "-T"),
    ("/usr/sbin/ufw", "status", "verbose"),
}

_SUDO_DENIED_MARKERS = (
    "a password is required",
    "is not allowed to execute",
    "may not run sudo",
    "not in the sudoers",
    "sorry, user",
    "a terminal is required",
)


@dataclass(frozen=True)
class CmdResult:
    rc: int
    stdout: str
    stderr: str
    error: str | None = None  # not_installed | permission_denied | timeout | None


@dataclass(frozen=True)
class FileStat:
    mode: int  # permission bits only
    owner: str
    group: str


class Host:
    def run(self, argv: list[str], privileged: bool = False, timeout: float = 30) -> CmdResult:
        if not Path(argv[0]).exists():
            return CmdResult(127, "", "", "not_installed")
        if privileged:
            if tuple(argv) not in PRIVILEGED:
                raise ValueError(f"command not whitelisted for sudo: {argv}")
            if os.geteuid() != 0:
                argv = ["/usr/bin/sudo", "-n", *argv]
        try:
            p = subprocess.run(  # noqa: S603
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
            )
        except subprocess.TimeoutExpired:
            return CmdResult(124, "", "", "timeout")
        except FileNotFoundError:
            return CmdResult(127, "", "", "not_installed")
        error = None
        low = p.stderr.lower()
        if p.returncode != 0 and (
            any(m in low for m in _SUDO_DENIED_MARKERS)
            or "permission denied" in low
            or "need to be root" in low
            or "no hostkeys available" in low
        ):
            error = "permission_denied"
        return CmdResult(p.returncode, p.stdout, p.stderr, error)

    def read_text(self, path: str) -> str | None:
        try:
            return Path(path).read_text(errors="replace")
        except (FileNotFoundError, NotADirectoryError):
            return None

    def exists(self, path: str) -> bool:
        return Path(path).exists()

    def mtime(self, path: str) -> float | None:
        try:
            return Path(path).stat().st_mtime
        except OSError:
            return None

    def stat(self, path: str) -> FileStat | None:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return None
        return FileStat(st.st_mode & 0o7777, _user(st.st_uid), _group(st.st_gid))

    def glob(self, pattern: str) -> list[str]:
        return sorted(glob.glob(pattern))

    def listening(self) -> list[dict]:
        """Listening TCP sockets and bound UDP sockets (ports are visible without root)."""
        out = set()
        for c in psutil.net_connections(kind="inet"):
            if not c.laddr:
                continue
            is_tcp = c.type == socket.SOCK_STREAM
            if is_tcp and c.status != psutil.CONN_LISTEN:
                continue
            if not is_tcp and c.raddr:
                continue
            addr = c.laddr.ip.split("%")[0]
            try:
                loop = ipaddress.ip_address(addr).is_loopback
            except ValueError:
                loop = False
            out.add(
                ("tcp" if is_tcp else "udp", c.laddr.port, addr, "loopback" if loop else "public")
            )
        return [
            {"proto": p, "port": port, "address": a, "scope": s}
            for p, port, a, s in sorted(out, key=lambda x: (x[0], x[1], x[2]))
        ][:200]

    def account_exists(self, name: str) -> bool:
        try:
            pwd.getpwnam(name)
            return True
        except (KeyError, UnicodeEncodeError, ValueError):
            return False


def _user(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def _group(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError:
        return str(gid)
