"""CPU and memory overhead of a running cloudguard-agent process (real host).

Samples the agent process and its children (e.g. the short-lived sudo'd `sshd -T`) every
--every seconds for --duration seconds. On a VM with the installed service:

    PID=$(systemctl show -p MainPID --value cloudguard-agent)
    sudo /opt/cloudguard-agent/venv/bin/python agent_overhead.py --pid $PID --duration 900

CPU % is relative to one core (100 % = one full core), as in `top`.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import time
from datetime import UTC, datetime
from pathlib import Path

import psutil


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--duration", type=int, default=900)
    ap.add_argument("--every", type=float, default=5.0)
    ap.add_argument("--label", default=platform.node())
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    args = ap.parse_args()

    proc = psutil.Process(args.pid)
    seen: dict[int, psutil.Process] = {}
    rows, t_end = [], time.monotonic() + args.duration
    cpu_start = proc.cpu_times()
    wall_start = time.monotonic()
    proc.cpu_percent(None)
    while time.monotonic() < t_end and proc.is_running():
        time.sleep(args.every)
        children = proc.children(recursive=True)
        for c in children:
            seen.setdefault(c.pid, c)
        cpu = proc.cpu_percent(None)
        rss = proc.memory_info().rss
        rows.append(
            {
                "t": datetime.now(UTC).isoformat(),
                "cpu_pct": round(cpu, 2),
                "rss_mb": round(rss / 2**20, 2),
                "children": len(children),
            }
        )
    ct = proc.cpu_times()
    wall = time.monotonic() - wall_start
    # cpu_times include children that have already exited and been waited for.
    total_cpu = (
        (ct.user - cpu_start.user)
        + (ct.system - cpu_start.system)
        + (ct.children_user - cpu_start.children_user)
        + (ct.children_system - cpu_start.children_system)
    )
    cpu_vals = [r["cpu_pct"] for r in rows]
    rss_vals = [r["rss_mb"] for r in rows]
    summary = {
        "label": args.label,
        "pid": args.pid,
        "cmdline": " ".join(proc.cmdline())[:200],
        "duration_s": round(wall, 1),
        "samples": len(rows),
        "cpu_count": os.cpu_count(),
        "cpu_avg_pct_of_one_core": round(100 * total_cpu / wall, 3),
        "cpu_sample_max_pct": max(cpu_vals) if cpu_vals else None,
        "rss_mean_mb": round(sum(rss_vals) / len(rss_vals), 1) if rss_vals else None,
        "rss_max_mb": max(rss_vals) if rss_vals else None,
        "child_processes_seen": len(seen),
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    with open(out / f"{stamp}-agent-overhead-raw.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["t", "cpu_pct", "rss_mb", "children"])
        w.writeheader()
        w.writerows(rows)
    (out / f"{stamp}-agent-overhead.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
