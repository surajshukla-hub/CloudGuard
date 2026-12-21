import json
import logging
from datetime import datetime

import httpx
import pytest

from cloudguard_agent.client import ApiClient
from cloudguard_agent.collector import Collector, RateCounter, host_info, parse_os_release
from cloudguard_agent.config import AgentConfig, ConfigError, load_config
from cloudguard_agent.runner import Runner
from cloudguard_agent.simulate import SCENARIOS, SimulatedSource

KEY = "cgk_abcdef0123_" + "s" * 43


def cfg(**kw):
    base = dict(server_url="http://127.0.0.1:8000", api_key=KEY, interval=30)
    base.update(kw)
    return AgentConfig(**base).validate()


# ---- configuration -------------------------------------------------------


def test_key_never_in_repr():
    assert KEY not in repr(cfg()) and "***" in repr(cfg())


@pytest.mark.parametrize("url", ["http://example.com", "http://10.0.0.5:8000", "ftp://x"])
def test_plain_http_only_to_loopback(url):
    with pytest.raises(ConfigError):
        cfg(server_url=url)


def test_https_and_loopback_http_allowed():
    assert cfg(server_url="https://cloudguard.lan/").server_url == "https://cloudguard.lan"
    cfg(server_url="http://localhost:8000")


def test_bad_key_and_interval_rejected():
    with pytest.raises(ConfigError):
        cfg(api_key="secret")
    with pytest.raises(ConfigError):
        cfg(interval=300)


def test_load_config_file_and_env(tmp_path, monkeypatch):
    keyfile = tmp_path / "key"
    keyfile.write_text(KEY + "\n")
    conf = tmp_path / "agent.toml"
    conf.write_text(f'server_url = "https://cg.example"\napi_key_file = "{keyfile}"\n')
    assert load_config(str(conf)).api_key == KEY
    monkeypatch.setenv("CLOUDGUARD_INTERVAL", "10")
    assert load_config(str(conf)).interval == 10
    conf.write_text('server_url = "https://x"\napi_key = "' + KEY + '"\nbogus = 1\n')
    with pytest.raises(ConfigError):
        load_config(str(conf))


# ---- collection ----------------------------------------------------------


def test_rate_counter_handles_first_sample_and_reset():
    rc = RateCounter()
    assert rc.update(0.0, 1000) is None
    assert rc.update(10.0, 3000) == 200.0
    assert rc.update(20.0, 500) is None  # counter reset
    assert rc.update(30.0, 1500) == 100.0


def test_real_collector_produces_valid_sample():
    s = Collector().collect()
    for k in ("cpu_pct", "mem_pct", "disk_root_pct"):
        assert 0 <= s[k] <= 100
    assert datetime.fromisoformat(s["collected_at"]).tzinfo is not None
    assert s["uptime_s"] >= 0
    assert set(host_info()) == {"hostname", "os_name", "os_version", "kernel"}


def test_parse_os_release():
    osr = parse_os_release('NAME="Ubuntu"\nVERSION_ID="24.04"\n# comment\n')
    assert osr == {"NAME": "Ubuntu", "VERSION_ID": "24.04"}


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_simulated_values_stay_in_scenario_range(scenario):
    src = SimulatedSource(scenario, seed=1)
    (clo, chi), (mlo, mhi), (dlo, dhi) = SCENARIOS[scenario]
    for _ in range(200):
        s = src()
        assert clo <= s["cpu_pct"] <= chi and mlo <= s["mem_pct"] <= mhi
        assert dlo <= s["disk_root_pct"] <= dhi


# ---- delivery: buffer, backoff, idempotent replay -------------------------


class FakeServer:
    def __init__(self):
        self.mode = "ok"
        self.received: list[dict] = []
        self.auth_headers: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.auth_headers.append(request.headers["authorization"])
        if self.mode == "down":
            raise httpx.ConnectError("refused")
        if self.mode == "unauth":
            return httpx.Response(401, json={"detail": "nope"})
        if self.mode == "invalid":
            return httpx.Response(422, json={"detail": "bad"})
        body = json.loads(request.content)
        self.received.extend(body["samples"])
        return httpx.Response(
            200, json={"accepted": len(body["samples"]), "duplicates": 0, "rejected": 0}
        )


def make_runner(server, buffer_max=5, batch_max=2):
    now = [0.0]
    client = ApiClient(cfg(), transport=httpx.MockTransport(server))
    r = Runner(
        "t",
        client,
        SimulatedSource("normal", seed=3),
        {"hostname": "h"},
        30,
        buffer_max,
        batch_max,
        clock=lambda: now[0],
    )
    return r, now


def test_buffers_while_down_then_replays_in_order():
    server = FakeServer()
    r, now = make_runner(server)
    server.mode = "down"
    for _ in range(3):
        r.tick()
        now[0] += 200  # past any backoff
    assert len(r.buffer) == 3 and r.failures == 3 and server.received == []
    server.mode = "ok"
    r.tick()
    assert len(r.buffer) == 0 and len(server.received) == 4
    times = [s["collected_at"] for s in server.received]
    assert times == sorted(times)


def test_buffer_is_bounded_and_drops_oldest():
    server = FakeServer()
    server.mode = "down"
    r, now = make_runner(server, buffer_max=3)
    ids = []
    for _ in range(5):
        r.tick()
        ids.append(r.buffer[-1]["sample_id"])
        now[0] += 200
    assert [s["sample_id"] for s in r.buffer] == ids[-3:] and r.dropped == 2


def test_backoff_skips_attempts_until_due():
    server = FakeServer()
    server.mode = "down"
    r, now = make_runner(server)
    r.tick()
    attempts = len(server.auth_headers)
    r.tick()  # clock not advanced: still backing off, no new request
    assert len(server.auth_headers) == attempts and len(r.buffer) == 2


def test_invalid_batch_dropped_not_retried_forever():
    server = FakeServer()
    server.mode = "invalid"
    r, _ = make_runner(server)
    r.tick()
    assert len(r.buffer) == 0


def test_auth_rejection_keeps_data_and_does_not_log_key(caplog):
    server = FakeServer()
    server.mode = "unauth"
    r, _ = make_runner(server)
    with caplog.at_level(logging.DEBUG):
        r.tick()
    assert len(r.buffer) == 1
    assert server.auth_headers[0] == f"Bearer {KEY}"
    assert KEY not in caplog.text
