"""API latency and throughput with 1, 5 and 10 simulated agents.

Two phases per tier (N agents, each a thread with its own registered server and key):
  steady  - realistic agent traffic for --duration s: one metrics batch per agent every
            --interval s, a 2-event batch every third cycle, one assessment at start;
  burst   - every agent sends single-sample metric batches back to back for --burst s,
            which measures the ingest throughput ceiling of this deployment.
Every request is written to a raw CSV; summaries go to JSON and Markdown.

    docker compose --profile eval run --rm eval loadtest.py
    python evaluation/loadtest.py --base http://127.0.0.1:8000 --api-pid <uvicorn pid>
Temporary simulated servers (eval-load-*) are deleted afterwards.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from cgclient import (  # noqa: E402
    DEFAULT_CA,
    Agent,
    Dashboard,
    check,
    credentials,
    percentile,
    sample,
    ssh_failure,
    tls_verify,
    unique,
    utcnow,
)

CHECKS = [
    "firewall",
    "ssh_root_login",
    "ssh_password_auth",
    "listening_services",
    "file_permissions",
    "security_updates",
]


class Recorder:
    def __init__(self) -> None:
        self.rows: list[dict] = []
        self.lock = threading.Lock()

    def timed(self, tier, phase, agent, endpoint, fn):
        t0 = time.perf_counter()
        start = time.time()
        try:
            status = fn().status_code
        except Exception as exc:  # noqa: BLE001 - recorded as an error row
            status = f"error:{type(exc).__name__}"
        ms = (time.perf_counter() - t0) * 1000
        with self.lock:
            self.rows.append(
                {
                    "tier": tier,
                    "phase": phase,
                    "agent": agent,
                    "endpoint": endpoint,
                    "start_unix": round(start, 3),
                    "latency_ms": round(ms, 2),
                    "status": status,
                }
            )


class ResourceSampler(threading.Thread):
    """Optional CPU/RSS sampling of the API process (local runs only)."""

    def __init__(self, pid: int | None) -> None:
        super().__init__(daemon=True)
        self.samples: list[tuple[float, float, float]] = []
        self.stop = threading.Event()
        self.proc = None
        if pid:
            import psutil

            self.proc = psutil.Process(pid)
            self.proc.cpu_percent(None)

    def run(self) -> None:
        while self.proc and not self.stop.wait(1.0):
            self.samples.append(
                (time.time(), self.proc.cpu_percent(None), self.proc.memory_info().rss / 2**20)
            )


def steady(rec, tier, i, agent: Agent, duration, interval):
    rec.timed(
        tier, "steady", i, "assessments", lambda: agent.assessment([check(c, "passed") for c in CHECKS])
    )
    end, cycle = time.monotonic() + duration, 0
    time.sleep(random.uniform(0, interval))  # spread agents like real start-up jitter
    while time.monotonic() < end:
        t0 = time.monotonic()
        rec.timed(tier, "steady", i, "metrics", lambda: agent.metrics(sample()))
        if cycle % 3 == 0:
            rec.timed(
                tier,
                "steady",
                i,
                "events",
                lambda: agent.events(
                    ssh_failure(f"198.51.100.{random.randint(1, 254)}"),
                    ssh_failure(f"198.51.100.{random.randint(1, 254)}"),
                ),
            )
        cycle += 1
        time.sleep(max(0.0, interval - (time.monotonic() - t0)))


def burst(rec, tier, i, agent: Agent, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        rec.timed(tier, "burst", i, "metrics", lambda: agent.metrics(sample()))


def summarise(rows, resources, steady_s: float):
    """Steady rates are offered load over the phase; burst rates are achieved throughput."""
    out = []
    keys = sorted({(r["tier"], r["phase"], r["endpoint"]) for r in rows})
    for tier, phase, ep in keys:
        sel = [r for r in rows if (r["tier"], r["phase"], r["endpoint"]) == (tier, phase, ep)]
        ok = [r["latency_ms"] for r in sel if r["status"] == 200]
        if phase == "burst":
            span = (max(r["start_unix"] for r in sel) - min(r["start_unix"] for r in sel)) or 1
        else:
            span = steady_s
        out.append(
            {
                "agents": tier,
                "phase": phase,
                "endpoint": ep,
                "requests": len(sel),
                "errors": len(sel) - len(ok),
                "req_per_s": round(len(sel) / span, 1),
                "p50_ms": round(percentile(ok, 50), 1),
                "p95_ms": round(percentile(ok, 95), 1),
                "p99_ms": round(percentile(ok, 99), 1),
                "max_ms": round(max(ok), 1) if ok else None,
            }
        )
    res = {}
    for tier, s in resources.items():
        if s:
            cpu = [x[1] for x in s]
            rss = [x[2] for x in s]
            res[tier] = {
                "api_cpu_mean_pct": round(sum(cpu) / len(cpu), 1),
                "api_cpu_max_pct": round(max(cpu), 1),
                "api_rss_max_mb": round(max(rss), 1),
            }
    return out, res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://caddy")
    ap.add_argument("--ca-cert", default=None)
    ap.add_argument("--agents", type=int, nargs="+", default=[1, 5, 10])
    ap.add_argument("--duration", type=int, default=120, help="steady phase seconds per tier")
    ap.add_argument("--interval", type=int, default=10, help="agent interval in the steady phase")
    ap.add_argument("--burst", type=int, default=20, help="burst phase seconds per tier")
    ap.add_argument("--api-pid", type=int, default=None, help="sample API CPU/RSS (local only)")
    ap.add_argument("--label", default="run", help="environment label stored with the results")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    ap.add_argument(
        "--summarise", metavar="RAW_CSV", help="only rebuild the summary from an existing raw CSV"
    )
    args = ap.parse_args()
    if args.summarise:
        return write_reports(
            Path(args.summarise).parent,
            Path(args.summarise).name[:16],
            list(csv.DictReader(open(args.summarise))),
            {},
            args,
        )
    ca = args.ca_cert or (DEFAULT_CA if args.base.startswith("https") and Path(DEFAULT_CA).exists() else None)
    verify = tls_verify(ca)
    admin = Dashboard(args.base, verify, *credentials("ADMIN", "Admin"))
    rec, resources = Recorder(), {}
    try:
        for n in args.agents:
            servers = [admin.register(unique(f"eval-load-{n:02d}")) for _ in range(n)]
            agents = [Agent(args.base, verify, key) for _, key in servers]
            sampler = ResourceSampler(args.api_pid)
            sampler.start()
            print(f"[{n} agent(s)] steady {args.duration}s at {args.interval}s interval", flush=True)
            threads = [
                threading.Thread(target=steady, args=(rec, n, i, a, args.duration, args.interval))
                for i, a in enumerate(agents)
            ]
            [t.start() for t in threads]
            [t.join() for t in threads]
            print(f"[{n} agent(s)] burst {args.burst}s", flush=True)
            threads = [
                threading.Thread(target=burst, args=(rec, n, i, a, args.burst)) for i, a in enumerate(agents)
            ]
            [t.start() for t in threads]
            [t.join() for t in threads]
            sampler.stop.set()
            resources[n] = sampler.samples
            for a in agents:
                a.close()
            for sid, _ in servers:
                admin.delete(sid)
    finally:
        admin.close()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    with open(out / f"{stamp}-load-raw.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rec.rows[0]))
        w.writeheader()
        w.writerows(rec.rows)
    return write_reports(out, stamp, rec.rows, resources, args)


def write_reports(out: Path, stamp: str, rows: list[dict], resources: dict, args) -> int:
    for r in rows:  # rows read back from CSV are strings
        r["tier"], r["latency_ms"], r["start_unix"] = (
            int(r["tier"]),
            float(r["latency_ms"]),
            float(r["start_unix"]),
        )
        r["status"] = int(r["status"]) if str(r["status"]).isdigit() else r["status"]
    previous = out / f"{stamp}-load-summary.json"
    # When re-summarising, keep the original run's metadata and resource samples.
    old = json.loads(previous.read_text()) if args.summarise and previous.exists() else {}
    res_kept = old.get("api_resources")
    summary, res = summarise(rows, resources, args.duration)
    res = res or res_kept or {}
    meta = {
        "label": old.get("label", args.label),
        "target": old.get("target", args.base),
        "finished_at": old.get("finished_at", utcnow().isoformat()),
        "duration_s": args.duration,
        "interval_s": args.interval,
        "burst_s": args.burst,
        "summary": summary,
        "api_resources": res,
    }
    (out / f"{stamp}-load-summary.json").write_text(json.dumps(meta, indent=2))
    lines = [
        f"# Load test {stamp} ({meta['label']})",
        "",
        f"Target `{meta['target']}`; steady "
        f"{args.duration} s at {args.interval} s interval; burst {args.burst} s.",
        "",
        "Steady req/s = offered load over the steady phase; burst req/s = achieved throughput.",
        "",
        "| Agents | Phase | Endpoint | Requests | Errors | req/s | p50 ms | p95 ms | p99 ms | max ms |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {s['agents']} | {s['phase']} | {s['endpoint']} | {s['requests']} | {s['errors']} | "
        f"{s['req_per_s']} | {s['p50_ms']} | {s['p95_ms']} | {s['p99_ms']} | {s['max_ms']} |"
        for s in summary
    ]
    if res:
        lines += ["", "| Agents | API CPU mean % | API CPU max % | API RSS max MB |", "|---|---|---|---|"]
        lines += [
            f"| {k} | {v['api_cpu_mean_pct']} | {v['api_cpu_max_pct']} | {v['api_rss_max_mb']} |"
            for k, v in res.items()
        ]
    (out / f"{stamp}-load-summary.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
