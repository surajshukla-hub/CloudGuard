"""Pure rule semantics (no database). See DECISIONS.md D-010 for the definitions.

Times are agent `collected_at` values compared with the server clock `now`.
Each function returns FIRE, CLEAR or HOLD. HOLD means "not enough fresh evidence
to change state": an open alert stays open and no new alert is created.
"""

import math
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum


class Decision(StrEnum):
    FIRE = "fire"
    CLEAR = "clear"
    HOLD = "hold"


@dataclass(frozen=True)
class Point:
    t: datetime
    value: float


@dataclass(frozen=True)
class Timing:
    interval_s: int = 30  # expected agent sampling interval

    @property
    def freshness_s(self) -> float:
        """Newest sample must be at most this old (2.5 intervals = 75 s by default)."""
        return self.interval_s * 2.5

    @property
    def max_gap_s(self) -> float:
        """Largest tolerated gap between consecutive samples inside a window."""
        return self.interval_s * 1.5


def _fresh_points(points: Sequence[Point], now: datetime, timing: Timing) -> list[Point]:
    """Points not in the future, sorted ascending. Empty if the newest one is stale."""
    usable = sorted((p for p in points if p.t <= now), key=lambda p: p.t)
    if not usable or (now - usable[-1].t).total_seconds() > timing.freshness_s:
        return []
    return usable


def evaluate_threshold(
    points: Sequence[Point],
    now: datetime,
    threshold: float,
    clear_threshold: float,
    duration_s: int,
    timing: Timing,
) -> tuple[Decision, float | None]:
    """Sustained (duration_s > 0) or instantaneous (duration_s == 0) "value > threshold".

    FIRE when every sample in the window is above `threshold` and the window has
    adequate coverage: newest sample fresh, at least ceil(duration/interval) samples,
    no gap above 1.5 intervals and span + one interval >= duration.
    CLEAR when the newest fresh sample is below `clear_threshold` (hysteresis).
    """
    usable = _fresh_points(points, now, timing)
    if not usable:
        return Decision.HOLD, None
    latest = usable[-1]

    if latest.value < clear_threshold:
        return Decision.CLEAR, latest.value

    if duration_s <= 0:
        return (Decision.FIRE if latest.value > threshold else Decision.HOLD), latest.value

    window_start = now - timedelta(seconds=duration_s + timing.interval_s)
    window = [p for p in usable if p.t >= window_start]
    min_samples = max(2, math.ceil(duration_s / timing.interval_s))
    if len(window) < min_samples:
        return Decision.HOLD, latest.value
    gaps_ok = all(
        (b.t - a.t).total_seconds() <= timing.max_gap_s
        for a, b in zip(window, window[1:], strict=False)
    )
    covered = (latest.t - window[0].t).total_seconds() + timing.interval_s >= duration_s
    if gaps_ok and covered and all(p.value > threshold for p in window):
        return Decision.FIRE, latest.value
    return Decision.HOLD, latest.value


def evaluate_heartbeat(
    last_seen_at: datetime | None, now: datetime, offline_after_s: int
) -> Decision:
    """FIRE when no authenticated ingest for more than offline_after_s (server clock)."""
    if last_seen_at is None:
        return Decision.HOLD  # registered but never reported: "pending", not offline
    if (now - last_seen_at).total_seconds() > offline_after_s:
        return Decision.FIRE
    return Decision.CLEAR


def evaluate_check(
    status: str | None, collected_at: datetime | None, now: datetime, stale_after_s: int
) -> Decision:
    """Failed-check rule (Batch 2).

    FIRE on a fresh "failed" result; CLEAR on a fresh "passed" or "warning" result.
    "unknown" (permissions, unsupported, errors) and stale results HOLD: lack of evidence
    is never treated as a fix, nor as a new failure.
    """
    if status is None or collected_at is None:
        return Decision.HOLD
    if (now - collected_at).total_seconds() > stale_after_s or collected_at > now:
        return Decision.HOLD
    if status == "failed":
        return Decision.FIRE
    if status in ("passed", "warning"):
        return Decision.CLEAR
    return Decision.HOLD


def evaluate_bruteforce(
    failures_in_window: int,
    last_failure_at: datetime | None,
    now: datetime,
    threshold: int,
    quiet_s: int,
    server_online: bool,
) -> Decision:
    """SSH brute-force rule per (server, source IP) (Batch 2).

    FIRE when at least `threshold` failures occurred inside the window (the caller counts
    only events whose occurred_at lies in [now - window, now], so replayed history cannot
    fire). CLEAR after `quiet_s` without failures, but only while the server is online:
    silence from an offline agent is not evidence that the attack stopped.
    """
    if failures_in_window >= threshold:
        return Decision.FIRE
    if not server_online:
        return Decision.HOLD
    if last_failure_at is None or (now - last_failure_at).total_seconds() > quiet_s:
        return Decision.CLEAR
    return Decision.HOLD
