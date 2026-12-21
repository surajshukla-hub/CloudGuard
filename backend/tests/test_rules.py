"""Pure rule semantics (DECISIONS.md D-010). No database needed."""

from datetime import UTC, datetime, timedelta

from app.modules.alerts.rules import Decision, Point, Timing, evaluate_heartbeat, evaluate_threshold

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
T = Timing(interval_s=30)


def pts(values, end_offset_s=5, step=30):
    """values oldest -> newest; newest sample is `end_offset_s` before NOW."""
    n = len(values)
    return [
        Point(NOW - timedelta(seconds=end_offset_s + step * (n - 1 - i)), v)
        for i, v in enumerate(values)
    ]


def cpu(points):
    return evaluate_threshold(points, NOW, 90, 85, 120, T)[0]


def test_sustained_breach_fires():
    assert cpu(pts([95, 96, 97, 98])) is Decision.FIRE
    assert cpu(pts([95, 96, 97, 98, 99])) is Decision.FIRE


def test_too_few_samples_holds():
    assert cpu(pts([95, 96, 97])) is Decision.HOLD


def test_single_dip_prevents_fire():
    assert cpu(pts([95, 80 + 7, 97, 98])) is Decision.HOLD


def test_gap_in_window_holds():
    points = pts([95, 96]) + [
        Point(NOW - timedelta(seconds=110), 97),
        Point(NOW - timedelta(seconds=140), 97),
    ]
    # 4 samples, but a 75 s gap between the 2nd-newest and the older pair
    assert cpu(points) is Decision.HOLD


def test_stale_data_holds_even_if_high():
    assert cpu(pts([99, 99, 99, 99, 99], end_offset_s=90)) is Decision.HOLD


def test_replayed_history_cannot_fire():
    # A backlog from one hour ago arrives now; nothing recent is above threshold.
    old = pts([99] * 10, end_offset_s=3600)
    assert cpu(old) is Decision.HOLD
    assert cpu(old + pts([50])) is Decision.CLEAR


def test_future_samples_ignored():
    future = [Point(NOW + timedelta(seconds=s), 99) for s in (10, 40, 70, 100)]
    assert cpu(future) is Decision.HOLD


def test_hysteresis():
    assert cpu(pts([95, 95, 95, 88])) is Decision.HOLD  # between clear and threshold
    assert cpu(pts([95, 95, 95, 84])) is Decision.CLEAR


def test_instant_rule():
    disk = lambda p: evaluate_threshold(p, NOW, 90, 85, 0, T)[0]  # noqa: E731
    assert disk(pts([91])) is Decision.FIRE
    assert disk(pts([89])) is Decision.HOLD
    assert disk(pts([50])) is Decision.CLEAR
    assert disk(pts([99], end_offset_s=200)) is Decision.HOLD


def test_heartbeat():
    assert evaluate_heartbeat(None, NOW, 90) is Decision.HOLD
    assert evaluate_heartbeat(NOW - timedelta(seconds=60), NOW, 90) is Decision.CLEAR
    assert evaluate_heartbeat(NOW - timedelta(seconds=91), NOW, 90) is Decision.FIRE
