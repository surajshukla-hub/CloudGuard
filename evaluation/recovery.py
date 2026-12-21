"""Agent disconnection and recovery, using the real agent delivery code.

One simulated agent (cloudguard_agent.Runner: bounded buffer, exponential backoff, replay)
runs against the API through a transport that can drop every request, simulating a network
outage between agent and server. Timeline: --before s connected, --outage s disconnected,
--after s connected again. Measured: offline-alert detection time, samples collected during
the outage, time to deliver the backlog after reconnection, samples stored (no gaps), and
offline-alert recovery time.

    docker compose --profile eval run --rm eval recovery.py
    python evaluation/recovery.py --base http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from cloudguard_agent.client import ApiClient  # noqa: E402
from cloudguard_agent.config import AgentConfig  # noqa: E402
from cloudguard_agent.runner import Runner  # noqa: E402
from cloudguard_agent.simulate import SimulatedSource, simulated_host  # noqa: E402

from cgclient import DEFAULT_CA, Dashboard, credentials, tls_verify, unique, utcnow  # noqa: E402


class SwitchableTransport(httpx.HTTPTransport):
    down = False

    def handle_request(self, request):
        if self.down:
            raise httpx.ConnectError("simulated network outage")
        return super().handle_request(request)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://caddy")
    ap.add_argument("--ca-cert", default=None)
    ap.add_argument("--interval", type=int, default=5)
    ap.add_argument("--before", type=int, default=30)
    ap.add_argument("--outage", type=int, default=150)
    ap.add_argument("--after", type=int, default=60)
    ap.add_argument("--label", default="run")
    ap.add_argument("--out", default=str(Path(__file__).parent / "results"))
    args = ap.parse_args()
    ca = args.ca_cert or (DEFAULT_CA if args.base.startswith("https") and Path(DEFAULT_CA).exists() else None)
    admin = Dashboard(args.base, tls_verify(ca), *credentials("ADMIN", "Admin"))
    sid, key = admin.register(unique("eval-recovery"))
    cfg = AgentConfig(server_url=args.base, api_key=key, ca_cert=ca, interval=args.interval)
    cfg.validate()  # same rules as a real agent: HTTPS, or plain HTTP to loopback only
    transport = SwitchableTransport(verify=tls_verify(ca))
    runner = Runner(
        "recovery",
        ApiClient(cfg, transport=transport),
        SimulatedSource("normal", seed=7),
        simulated_host(key.split("_")[1]),
        args.interval,
        buffer_max=120,
        batch_max=100,
    )
    stop = threading.Event()
    thread = threading.Thread(target=runner.run_forever, args=(stop,), daemon=True)
    result: dict = {
        "label": args.label,
        "target": args.base,
        "interval_s": args.interval,
        "outage_s": args.outage,
    }
    try:
        thread.start()
        time.sleep(args.before)
        sent_before = runner.sent
        transport.down = True
        t_down, down_at = time.monotonic(), utcnow()
        print(f"outage started; waiting {args.outage} s", flush=True)
        offline_alert = None
        while time.monotonic() - t_down < args.outage:
            if offline_alert is None:
                offline_alert = admin.wait_alert(sid, "server_offline", 1, poll=1)
            time.sleep(2)
        buffered_at_reconnect = len(runner.buffer)
        failed_attempts = runner.failures  # consecutive failed delivery attempts
        transport.down = False
        t_up, up_at = time.monotonic(), utcnow()
        delivered_after = None
        while time.monotonic() - t_up < args.after:
            if delivered_after is None and not runner.buffer:
                delivered_after = time.monotonic() - t_up
            time.sleep(0.5)
        resolved = admin.wait_alert(sid, "server_offline", 1, status="resolved")
        stop.set()
        thread.join(timeout=10)
        series = admin.get(f"/servers/{sid}/metrics?range=15m").json()
        stored = sum(p["samples"] for p in series["points"])
        expected = runner.sent  # every collected sample, before, during and after the outage
        result.update(
            {
                "samples_sent_before_outage": sent_before,
                "samples_buffered_during_outage": buffered_at_reconnect,
                "samples_dropped_by_buffer": runner.dropped,
                "backlog_delivered_s_after_reconnect": None
                if delivered_after is None
                else round(delivered_after, 1),
                "samples_reported_sent_by_agent": expected,
                "samples_stored_on_server": stored,
                "no_data_lost": stored == expected and runner.dropped == 0,
                "offline_alert_opened_s_after_disconnect": None
                if not offline_alert
                else round((datetime.fromisoformat(offline_alert["opened_at"]) - down_at).total_seconds(), 1),
                "offline_alert_resolved_s_after_reconnect": None
                if not resolved
                else round((datetime.fromisoformat(resolved["resolved_at"]) - up_at).total_seconds(), 1),
                "failed_delivery_attempts_during_outage": failed_attempts,
            }
        )
    finally:
        stop.set()
        admin.delete(sid)
        admin.close()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    (out / f"{stamp}-recovery.json").write_text(json.dumps(result, indent=2))
    lines = [
        f"# Disconnection and recovery {stamp} ({args.label})",
        "",
        "| Measure | Value |",
        "|---|---|",
    ] + [f"| {k} | {v} |" for k, v in result.items() if k not in ("label", "target")]
    (out / f"{stamp}-recovery.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return 0 if result.get("no_data_lost") else 1


if __name__ == "__main__":
    raise SystemExit(main())
