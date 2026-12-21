"""cloudguard-agent entry point.

cloudguard-agent run --config /etc/cloudguard/agent.toml
cloudguard-agent simulate --scenario normal [--keys-file keys.txt]
"""

import argparse
import getpass
import logging
import signal
import sys
import threading
from pathlib import Path

from cloudguard_agent import __version__
from cloudguard_agent.client import ApiClient
from cloudguard_agent.collector import Collector, host_info
from cloudguard_agent.config import AgentConfig, ConfigError, load_config
from cloudguard_agent.runner import Runner
from cloudguard_agent.security.checks import build_assessment, run_checks
from cloudguard_agent.security.host import Host
from cloudguard_agent.security.journal import JournalReader, StateStore
from cloudguard_agent.security.simulated import (
    EVENT_MODES,
    SECURITY_PROFILES,
    SimulatedAssessor,
    SimulatedEvents,
)
from cloudguard_agent.simulate import SCENARIOS, SimulatedSource, simulated_host

log = logging.getLogger("cloudguard.agent")


def _install_signal_handlers(stop: threading.Event) -> None:
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())


def cmd_run(args: argparse.Namespace) -> int:
    cfg = load_config(args.config)
    stop = threading.Event()
    _install_signal_handlers(stop)
    client = ApiClient(cfg)
    host = Host()
    assessor = None
    if cfg.security_checks:

        def assessor() -> dict:
            return build_assessment(run_checks(host), __version__)

    events = None
    if cfg.collect_events:
        events = JournalReader(
            StateStore(cfg.state_dir), host.account_exists, ignore_users={getpass.getuser()}
        )
    runner = Runner(
        "agent",
        client,
        Collector().collect,
        host_info(),
        cfg.interval,
        cfg.buffer_max,
        cfg.batch_max,
        assessor=assessor,
        assessment_interval=cfg.assessment_interval,
        events=events,
    )
    try:
        runner.run_forever(stop)
    finally:
        client.close()
    return 0


def _read_keys(path: str) -> list[str]:
    keys = [ln.strip() for ln in Path(path).read_text().splitlines()]
    return [k for k in keys if k and not k.startswith("#")]


def cmd_simulate(args: argparse.Namespace) -> int:
    if args.keys_file:
        keys = _read_keys(args.keys_file)
        if not keys:
            raise ConfigError("no API keys found in keys file")
        cfg = load_config(args.config, api_key=keys[0])
    else:
        cfg = load_config(args.config)  # key from config file or CLOUDGUARD_API_KEY
        keys = [cfg.api_key]

    stop = threading.Event()
    _install_signal_handlers(stop)
    threads, clients = [], []
    for i, key in enumerate(keys, start=1):
        agent_cfg = AgentConfig(
            server_url=cfg.server_url,
            api_key=key,
            ca_cert=cfg.ca_cert,
            interval=cfg.interval,
            buffer_max=cfg.buffer_max,
            batch_max=cfg.batch_max,
            assessment_interval=cfg.assessment_interval,
        ).validate()
        client = ApiClient(agent_cfg)
        clients.append(client)
        runner = Runner(
            f"sim-{i:02d}",
            client,
            SimulatedSource(args.scenario, seed=i),
            simulated_host(key.split("_")[1]),
            agent_cfg.interval,
            agent_cfg.buffer_max,
            agent_cfg.batch_max,
            assessor=None
            if args.security == "off"
            else SimulatedAssessor(args.security, __version__),
            assessment_interval=agent_cfg.assessment_interval,
            events=SimulatedEvents(args.events, seed=i),
        )
        t = threading.Thread(target=runner.run_forever, args=(stop,), daemon=True)
        threads.append(t)
        t.start()
    log.info(
        "simulating %d agent(s): scenario=%s security=%s events=%s; Ctrl+C to stop",
        len(keys),
        args.scenario,
        args.security,
        args.events,
    )
    while any(t.is_alive() for t in threads):
        stop.wait(1)
        if stop.is_set():
            break
    for t in threads:
        t.join(timeout=15)
    for c in clients:
        c.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloudguard-agent")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("-v", "--verbose", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="Monitor this Linux host")
    run.add_argument("--config", default="/etc/cloudguard/agent.toml")
    run.set_defaults(func=cmd_run)

    sim = sub.add_parser("simulate", help="Run simulated agents (clearly flagged as simulated)")
    sim.add_argument("--config", help="Optional TOML; env vars also work")
    sim.add_argument("--keys-file", help="One API key per line; one simulated agent per key")
    sim.add_argument("--scenario", choices=sorted(SCENARIOS), default="normal")
    sim.add_argument(
        "--security",
        choices=[*SECURITY_PROFILES, "off"],
        default="hardened",
        help="Synthetic security posture (off = metrics only, like Batch 1)",
    )
    sim.add_argument(
        "--events",
        choices=EVENT_MODES,
        default="normal",
        help="Synthetic auth events; 'bruteforce' adds attacks from 203.0.113.50",
    )
    sim.set_defaults(func=cmd_simulate)

    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)  # never log request headers
    try:
        return args.func(args)
    except (ConfigError, OSError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
