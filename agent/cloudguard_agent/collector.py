"""Real metric collection with psutil. Returns samples in the ingest schema."""

import platform
import socket
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

import psutil


class RateCounter:
    """Turns monotonically increasing byte counters into bytes/second.

    Returns None for the first observation and after a counter reset/wrap
    (e.g. interface re-created), instead of reporting a bogus negative rate.
    """

    def __init__(self) -> None:
        self._last: tuple[float, int] | None = None

    def update(self, ts: float, value: int) -> float | None:
        prev, self._last = self._last, (ts, value)
        if prev is None:
            return None
        dt, dv = ts - prev[0], value - prev[1]
        if dt <= 0 or dv < 0:
            return None
        return dv / dt


def parse_os_release(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def host_info() -> dict:
    osr: dict[str, str] = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            osr = parse_os_release(Path(p).read_text())
            break
        except OSError:
            continue
    return {
        "hostname": socket.gethostname()[:255],
        "os_name": (osr.get("NAME") or platform.system())[:128],
        "os_version": (osr.get("VERSION_ID") or "")[:64] or None,
        "kernel": platform.release()[:128],
    }


def _rx_tx() -> tuple[int, int]:
    """Sum of all non-loopback interfaces."""
    rx = tx = 0
    for name, c in psutil.net_io_counters(pernic=True).items():
        if name == "lo" or name.startswith("lo"):
            continue
        rx += c.bytes_recv
        tx += c.bytes_sent
    return rx, tx


class Collector:
    def __init__(self, disk_path: str = "/") -> None:
        self.disk_path = disk_path
        self._rx, self._tx = RateCounter(), RateCounter()
        psutil.cpu_percent(interval=None)  # prime: first call always returns 0.0
        self._prime_net()

    def _prime_net(self) -> None:
        ts = time.monotonic()
        rx, tx = _rx_tx()
        self._rx.update(ts, rx)
        self._tx.update(ts, tx)

    def collect(self) -> dict:
        ts = time.monotonic()
        rx, tx = _rx_tx()
        return {
            "sample_id": str(uuid.uuid4()),
            "collected_at": datetime.now(UTC).isoformat(),
            "cpu_pct": round(psutil.cpu_percent(interval=None), 2),
            "mem_pct": round(psutil.virtual_memory().percent, 2),
            "disk_root_pct": round(psutil.disk_usage(self.disk_path).percent, 2),
            "net_rx_bps": self._round(self._rx.update(ts, rx)),
            "net_tx_bps": self._round(self._tx.update(ts, tx)),
            "uptime_s": int(time.time() - psutil.boot_time()),
        }

    @staticmethod
    def _round(v: float | None) -> float | None:
        return None if v is None else round(v, 1)
