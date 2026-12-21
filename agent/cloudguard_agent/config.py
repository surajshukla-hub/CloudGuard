"""Agent configuration: TOML file, overridable by environment variables.

Environment overrides: CLOUDGUARD_SERVER_URL, CLOUDGUARD_API_KEY, CLOUDGUARD_CA_CERT,
CLOUDGUARD_INTERVAL, CLOUDGUARD_ASSESSMENT_INTERVAL. The API key is never printed (see __repr__).
"""

import ipaddress
import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

MIN_INTERVAL, MAX_INTERVAL = 5, 30


class ConfigError(ValueError):
    pass


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class AgentConfig:
    server_url: str
    api_key: str = field(repr=False)
    ca_cert: str | None = None
    interval: int = 30
    buffer_max: int = 120  # ~1 hour of samples at 30 s
    batch_max: int = 100
    timeout: float = 10.0
    # Batch 2
    security_checks: bool = True
    assessment_interval: int = 900  # seconds between security assessments
    collect_events: bool = True
    state_dir: str = "/var/lib/cloudguard"  # journal cursor (systemd StateDirectory)

    def __repr__(self) -> str:  # explicit: never expose the key in logs or tracebacks
        return (
            f"AgentConfig(server_url={self.server_url!r}, api_key='***', "
            f"ca_cert={self.ca_cert!r}, interval={self.interval})"
        )

    def validate(self) -> "AgentConfig":
        url = urlparse(self.server_url)
        if url.scheme not in ("https", "http") or not url.hostname:
            raise ConfigError("server_url must be an http(s) URL")
        if url.scheme == "http" and not _is_loopback(url.hostname):
            raise ConfigError("Plain HTTP is only allowed to a loopback address; use https://")
        if not self.api_key or not self.api_key.startswith("cgk_"):
            raise ConfigError("api_key is missing or malformed (expected cgk_...)")
        if self.ca_cert and not Path(self.ca_cert).is_file():
            raise ConfigError(f"ca_cert not found: {self.ca_cert}")
        if not MIN_INTERVAL <= self.interval <= MAX_INTERVAL:
            raise ConfigError(f"interval must be between {MIN_INTERVAL} and {MAX_INTERVAL} s")
        if not 60 <= self.assessment_interval <= 86400:
            raise ConfigError("assessment_interval must be between 60 and 86400 s")
        if self.buffer_max < 1 or not 1 <= self.batch_max <= 200:
            raise ConfigError("buffer_max must be >= 1 and batch_max between 1 and 200")
        self.server_url = self.server_url.rstrip("/")
        return self


def load_config(path: str | None, **overrides) -> AgentConfig:
    data: dict = {}
    if path:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        if "api_key_file" in data:
            data["api_key"] = Path(data.pop("api_key_file")).read_text().strip()
    env = {
        "server_url": os.environ.get("CLOUDGUARD_SERVER_URL"),
        "api_key": os.environ.get("CLOUDGUARD_API_KEY"),
        "ca_cert": os.environ.get("CLOUDGUARD_CA_CERT"),
        "interval": os.environ.get("CLOUDGUARD_INTERVAL"),
        "assessment_interval": os.environ.get("CLOUDGUARD_ASSESSMENT_INTERVAL"),
    }
    for source in (env, overrides):
        data.update({k: v for k, v in source.items() if v not in (None, "")})
    for k in ("interval", "assessment_interval"):
        if k in data:
            data[k] = int(data[k])
    known = AgentConfig.__dataclass_fields__.keys()
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"Unknown config keys: {', '.join(sorted(unknown))}")
    if "server_url" not in data:
        raise ConfigError("server_url is required")
    if "api_key" not in data:
        raise ConfigError("api_key is required (config file, api_key_file or CLOUDGUARD_API_KEY)")
    return AgentConfig(**data).validate()
