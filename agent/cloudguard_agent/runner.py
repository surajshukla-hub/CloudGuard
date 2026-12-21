"""Collection loop with bounded buffers and exponential backoff.

Metric samples are collected on schedule even while the server is unreachable; they are
kept in memory (bounded, oldest dropped first) and replayed with their original
timestamps. Batch 2 adds two optional channels with the same delivery rules:

* security assessments: run every `assessment_interval` seconds; only the newest
  undelivered assessment is kept (an older one would be stale anyway);
* authentication events: read every cycle; buffered (bounded); the journal cursor is
  committed only after the server accepted everything read up to it.

A restart loses the in-memory buffers (DECISIONS D-012); events are re-read from the last
committed cursor and deduplicated by the server.
"""

import logging
import random
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Protocol

from cloudguard_agent.client import ApiClient, AuthRejected, SendError

log = logging.getLogger("cloudguard.agent")

BACKOFF_BASE_S = 5.0
BACKOFF_MAX_S = 60.0  # caps reconnection delay after an outage (D-033)
EVENT_BUFFER_MAX = 2000
EVENT_BATCH_MAX = 500


class EventSource(Protocol):
    last_error: str | None

    def read(self) -> tuple[list[dict], str | None]: ...

    def commit(self, cursor: str | None) -> None: ...


class Runner:
    def __init__(
        self,
        name: str,
        client: ApiClient,
        source: Callable[[], dict],
        host: dict,
        interval: int,
        buffer_max: int,
        batch_max: int,
        clock: Callable[[], float] = time.monotonic,
        assessor: Callable[[], dict] | None = None,
        assessment_interval: int = 900,
        events: EventSource | None = None,
    ) -> None:
        self.name = name
        self.client = client
        self.source = source
        self.host = host
        self.interval = interval
        self.batch_max = batch_max
        self.buffer: deque[dict] = deque(maxlen=buffer_max)
        self.clock = clock
        self.failures = 0
        self.next_attempt = 0.0
        self.dropped = 0
        self.sent = 0
        # Batch 2 channels
        self.assessor = assessor
        self.assessment_interval = assessment_interval
        self.next_assessment = 0.0
        self.pending_assessment: dict | None = None
        self.events = events
        self.event_buffer: deque[dict] = deque(maxlen=EVENT_BUFFER_MAX)
        self.pending_cursor: str | None = None
        self.events_dropped = 0

    def _backoff(self) -> float:
        delay = min(BACKOFF_MAX_S, BACKOFF_BASE_S * 2 ** min(self.failures, 10))
        return delay * random.uniform(0.5, 1.0)

    # ---- collection --------------------------------------------------------------

    def tick(self) -> None:
        """Collect one sample (plus due assessments and new events), then try to flush."""
        if len(self.buffer) == self.buffer.maxlen:
            self.dropped += 1
        self.buffer.append(self.source())

        if self.assessor and self.clock() >= self.next_assessment:
            self.next_assessment = self.clock() + self.assessment_interval
            try:
                self.pending_assessment = self.assessor()  # replaces any undelivered one
            except Exception:
                log.exception("[%s] security assessment failed", self.name)

        if self.events:
            try:
                new, cursor = self.events.read()
            except Exception:
                log.exception("[%s] reading security events failed", self.name)
                new, cursor = [], None
            for ev in new:
                if len(self.event_buffer) == self.event_buffer.maxlen:
                    self.events_dropped += 1
                self.event_buffer.append(ev)
            if cursor:
                self.pending_cursor = cursor

        if self.clock() >= self.next_attempt:
            self.flush()

    # ---- delivery ------------------------------------------------------------------

    def _failed(self, exc: SendError, what: str) -> None:
        self.failures += 1
        wait = BACKOFF_MAX_S if isinstance(exc, AuthRejected) else self._backoff()
        self.next_attempt = self.clock() + wait
        log.warning(
            "[%s] sending %s failed (%s); %d samples, %d events buffered; retry in %.0fs",
            self.name,
            what,
            exc,
            len(self.buffer),
            len(self.event_buffer),
            wait,
        )

    def _succeeded(self) -> None:
        if self.failures:
            log.info("[%s] connection restored; delivered backlog", self.name)
        self.failures = 0
        self.next_attempt = 0.0

    def _drain(self, buf: deque, send: Callable[[list], object], size: int, what: str) -> bool:
        while buf:
            batch = [buf[i] for i in range(min(size, len(buf)))]
            try:
                send(batch)
            except SendError as exc:
                if not exc.retryable:
                    log.error("[%s] %s; dropping %d %s", self.name, exc, len(batch), what)
                    for _ in batch:
                        buf.popleft()
                    continue
                self._failed(exc, what)
                return False
            for _ in batch:
                buf.popleft()
            if what == "samples":
                self.sent += len(batch)
            self._succeeded()
        return True

    def flush(self) -> None:
        if not self._drain(
            self.buffer, lambda b: self.client.send_metrics(self.host, b), self.batch_max, "samples"
        ):
            return
        if self.pending_assessment is not None:
            try:
                self.client.send_assessment(self.pending_assessment)
                self.pending_assessment = None
                self._succeeded()
            except SendError as exc:
                if exc.retryable:
                    self._failed(exc, "assessment")
                    return
                log.error("[%s] %s; dropping assessment", self.name, exc)
                self.pending_assessment = None
        if self.events is None:
            return
        if self._drain(self.event_buffer, self.client.send_events, EVENT_BATCH_MAX, "events"):
            if self.pending_cursor:
                self.events.commit(self.pending_cursor)
                self.pending_cursor = None

    def run_forever(self, stop: threading.Event) -> None:
        log.info(
            "[%s] started: interval=%ss security=%s events=%s",
            self.name,
            self.interval,
            bool(self.assessor),
            bool(self.events),
        )
        while not stop.is_set():
            started = time.monotonic()
            try:
                self.tick()
            except Exception:  # never let one bad cycle kill the agent
                log.exception("[%s] collection cycle failed", self.name)
            stop.wait(max(0.0, self.interval - (time.monotonic() - started)))
        log.info(
            "[%s] stopped (sent=%d, buffered=%d, dropped=%d)",
            self.name,
            self.sent,
            len(self.buffer),
            self.dropped,
        )
