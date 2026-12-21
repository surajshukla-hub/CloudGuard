"""Detection delay and correctness with controlled, synthetic test conditions.

Each case gets its own temporary simulated server, and all cases run in parallel. Positive
cases must raise the named alert; negative cases must raise nothing during the observation
window. Delay = alert.opened_at (server clock) - onset, where onset is when the condition
first became true on the client (same host, so the clocks agree).

    docker compose --profile eval run --rm eval detection.py
    python evaluation/detection.py --base http://127.0.0.1:8000

Runs for about --observe seconds (default 240). Servers named eval-det-* are deleted afterwards.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from cgclient import (  # noqa: E402
    DEFAULT_CA,
    Agent,
    Dashboard,
    ago,
    check,
    credentials,
    sample,
    ssh_failure,
    tls_verify,
    unique,
    utcnow,
)

# name: (expected rule or None, design expectation for the delay)
CASES = {
    "cpu_sustained_95": ("cpu_high", "~90-120 s coverage + <= 15 s evaluation"),
    "mem_sustained_92": ("mem_high", "~90-120 s coverage + <= 15 s evaluation"),
    "disk_95": ("disk_high", "<= 15 s evaluation"),
    "ssh_5_failures": ("ssh_bruteforce", "<= 15 s evaluation"),
    "check_failed": ("check_failed", "<= 15 s evaluation"),
    "agent_silent": ("server_offline", "90 s + <= 15 s evaluation"),
    "neg_cpu_spike_30s": (None, "3 high samples, then normal"),
    "neg_ssh_4_failures": (None, "4 failures in 5 minutes"),
    "neg_replayed_history": (None, "20 high samples from 1 h ago delivered late"),
    "neg_unknown_check": (None, "unknown (permission_denied)"),
    "neg_stale_failed_check": (None, "failed result collected 2 h ago"),
    "neg_disk_89": (None, "just below the 90 % threshold"),
}


def scenario(name: str, agent: Agent, stop: threading.Event, interval: float, onset: dict):
    def tick(**kw):
        agent.metrics(sample(**kw))

    if name == "agent_silent":
        tick()
        onset[name] = utcnow()  # heartbeat stops now
        return
    if name == "neg_replayed_history":
        agent.metrics(*[sample(ago(3600 - i * 10), cpu=99, mem=99, disk=99) for i in range(20)])
    if name == "neg_stale_failed_check":
        agent.assessment([check("firewall", "failed")], collected_at=ago(7200))
    if name == "neg_unknown_check":
        agent.assessment([check("security_updates", "unknown", "permission_denied")])
    cycle = 0
    while not stop.is_set():
        if name == "cpu_sustained_95":
            if cycle == 0:
                onset[name] = utcnow()
            tick(cpu=95)
        elif name == "mem_sustained_92":
            if cycle == 0:
                onset[name] = utcnow()
            tick(mem=92)
        elif name == "disk_95":
            tick(disk=95)
            if cycle == 0:
                onset[name] = utcnow()
        elif name == "neg_cpu_spike_30s":
            tick(cpu=97 if cycle < 3 else 20)
        elif name == "neg_disk_89":
            tick(disk=89)
        else:
            tick()
        if cycle == 0 and name == "ssh_5_failures":
            agent.events(*[ssh_failure("203.0.113.90") for _ in range(5)])
            onset[name] = utcnow()
        if cycle == 0 and name == "neg_ssh_4_failures":
            agent.events(*[ssh_failure("203.0.113.91") for _ in range(4)])
        if cycle == 0 and name == "check_failed":
            agent.assessment([check("ssh_password_auth", "failed")])
            onset[name] = utcnow()
        cycle += 1
        stop.wait(interval)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://caddy")
    ap.add_argument("--ca-cert", default=None)
    ap.add_argument("--interval", type=float, default=10.0, help="simulated agent interval (s)")
    ap.add_argument("--observe", type=int, default=240, help="observation window (s)")
    ap.add_argument("--label", default="run")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    args = ap.parse_args()
    ca = args.ca_cert or (DEFAULT_CA if args.base.startswith("https") and Path(DEFAULT_CA).exists() else None)
    verify = tls_verify(ca)
    admin = Dashboard(args.base, verify, *credentials("ADMIN", "Admin"))
    stop, onset, threads, servers = threading.Event(), {}, [], {}
    try:
        for name in CASES:
            sid, key = admin.register(unique("eval-det"))
            servers[name] = (sid, Agent(args.base, verify, key))
        started = utcnow()
        for name, (_, agent) in servers.items():
            t = threading.Thread(target=scenario, args=(name, agent, stop, args.interval, onset))
            t.start()
            threads.append(t)
        print(f"observing {len(CASES)} cases for {args.observe} s ...", flush=True)
        time.sleep(args.observe)
        stop.set()
        [t.join() for t in threads]
        rows = []
        for name, (expected, design) in CASES.items():
            sid, _ = servers[name]
            alerts = admin.alerts(sid, "all")
            hit = [a for a in alerts if a["rule_key"] == expected] if expected else []
            first = min(hit, key=lambda a: a["opened_at"]) if hit else None
            delay = None
            if first and name in onset:
                delay = (datetime.fromisoformat(first["opened_at"]) - onset[name]).total_seconds()
            observed = sorted({a["rule_key"] for a in alerts})
            correct = (bool(first) and observed == [expected]) if expected else not alerts
            rows.append(
                {
                    "case": name,
                    "expected": expected or "no alert",
                    "observed": ", ".join(observed) or "no alert",
                    "correct": correct,
                    "delay_s": None if delay is None else round(delay, 1),
                    "design": design,
                }
            )
    finally:
        for sid, agent in servers.values():
            agent.close()
            admin.delete(sid)
        admin.close()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    (out / f"{stamp}-detection.json").write_text(
        json.dumps(
            {
                "label": args.label,
                "target": args.base,
                "started_at": started.isoformat(),
                "interval_s": args.interval,
                "observe_s": args.observe,
                "cases": rows,
            },
            indent=2,
        )
    )
    lines = [
        f"# Detection delay and correctness {stamp} ({args.label})",
        "",
        f"Agent interval {args.interval} s, observation window {args.observe} s, worker "
        "evaluation every 15 s.",
        "",
        "| Case | Expected | Observed | Correct | Delay (s) | Design expectation |",
        "|---|---|---|---|---|---|",
    ]
    lines += [
        f"| {r['case']} | {r['expected']} | {r['observed']} | "
        f"{'yes' if r['correct'] else 'NO'} | {'' if r['delay_s'] is None else r['delay_s']} | "
        f"{r['design']} |"
        for r in rows
    ]
    correct = sum(r["correct"] for r in rows)
    lines += ["", f"Correct: {correct}/{len(rows)}"]
    (out / f"{stamp}-detection.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if correct == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
