"""Ingest exactly one simulated agent-day so storage growth can be measured.

One day at the default rates = 2880 metric samples (30 s), 96 assessments x 6 checks
(15 min) and --events security events (default 1000; an Internet-facing SSH server can see
far more). All timestamps lie within the last 24 hours (the ingest acceptance window).
Measure database size before and after with storage.sql:

    Get-Content evaluation\\storage.sql | docker compose exec -T db psql -U cloudguard -d cloudguard
    docker compose --profile eval run --rm eval storage_growth.py
    Get-Content evaluation\\storage.sql | docker compose exec -T db psql -U cloudguard -d cloudguard
    docker compose --profile eval run --rm eval storage_growth.py --delete <server_id>
"""

from __future__ import annotations

import argparse
import random
import sys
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
)

CHECKS = [
    "firewall",
    "ssh_root_login",
    "ssh_password_auth",
    "listening_services",
    "file_permissions",
    "security_updates",
]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base", default="https://caddy")
    ap.add_argument("--ca-cert", default=None)
    ap.add_argument("--events", type=int, default=1000)
    ap.add_argument("--delete", metavar="SERVER_ID", help="delete a server created earlier")
    args = ap.parse_args()
    ca = args.ca_cert or (DEFAULT_CA if args.base.startswith("https") and Path(DEFAULT_CA).exists() else None)
    verify = tls_verify(ca)
    admin = Dashboard(args.base, verify, *credentials("ADMIN", "Admin"))
    if args.delete:
        admin.delete(args.delete)
        print(f"deleted {args.delete}")
        return 0
    sid, key = admin.register(unique("eval-storage"))
    agent = Agent(args.base, verify, key)
    rng = random.Random(1)
    day = 86400 - 120  # stay safely inside the 24 h window
    samples = [
        sample(ago(day - i * 30), cpu=rng.uniform(5, 60), mem=rng.uniform(30, 70), disk=55)
        for i in range(2880)
    ]
    for i in range(0, len(samples), 200):
        assert agent.metrics(*samples[i : i + 200]).json()["accepted"] == len(samples[i : i + 200])
    for i in range(96):
        agent.assessment([check(c, "passed") for c in CHECKS], collected_at=ago(day - i * 900))
    evs = [
        ssh_failure(f"198.51.100.{rng.randint(1, 254)}", ago(rng.uniform(60, day)))
        for _ in range(args.events)
    ]
    for i in range(0, len(evs), 500):
        agent.events(*evs[i : i + 500])
    print(
        f"ingested one agent-day into server {sid}: 2880 samples, {96 * 6} check results, "
        f"{args.events} events. Take the 'after' snapshot, then delete with --delete {sid}"
    )
    agent.close()
    admin.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
