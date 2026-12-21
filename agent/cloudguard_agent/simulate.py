"""Synthetic metric sources for simulated agents.

Simulated servers must be registered with "simulated" ticked in the dashboard,
so the server stores is_simulated=true and real and simulated data stay distinct.
Simulated host info is labelled "(simulated)" as a second safeguard.
"""

import random
import time
import uuid
from datetime import UTC, datetime

SCENARIOS = {
    # name: (cpu range, mem range, disk range)
    "normal": ((8, 35), (35, 60), (40, 60)),
    "cpu-spike": ((93, 99), (35, 60), (40, 60)),
    "memory-pressure": ((10, 35), (88, 96), (40, 60)),
    "disk-full": ((8, 35), (35, 60), (93, 97)),
    "all-high": ((93, 99), (88, 96), (93, 97)),
}


class SimulatedSource:
    """Bounded random walk inside the scenario's ranges, so charts look plausible."""

    def __init__(self, scenario: str, seed: int | None = None) -> None:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario {scenario!r}; choose from {', '.join(SCENARIOS)}")
        self.ranges = SCENARIOS[scenario]
        self.rng = random.Random(seed)
        self.values = [self.rng.uniform(lo, hi) for lo, hi in self.ranges]
        self.started = time.time() - self.rng.randint(3600, 30 * 86400)

    def _step(self, i: int) -> float:
        lo, hi = self.ranges[i]
        v = self.values[i] + self.rng.uniform(-(hi - lo) * 0.15, (hi - lo) * 0.15)
        self.values[i] = min(hi, max(lo, v))
        return round(self.values[i], 2)

    def __call__(self) -> dict:
        return {
            "sample_id": str(uuid.uuid4()),
            "collected_at": datetime.now(UTC).isoformat(),
            "cpu_pct": self._step(0),
            "mem_pct": self._step(1),
            "disk_root_pct": self._step(2),
            "net_rx_bps": round(self.rng.uniform(2e3, 4e5), 1),
            "net_tx_bps": round(self.rng.uniform(1e3, 2e5), 1),
            "uptime_s": int(time.time() - self.started),
        }


def simulated_host(key_prefix: str) -> dict:
    """Hostname derived from the key's public prefix, so each simulated agent is distinct."""
    return {
        "hostname": f"sim-{key_prefix}",
        "os_name": "Ubuntu (simulated)",
        "os_version": "24.04",
        "kernel": "simulated",
    }
