"""HTTP client for the CloudGuard ingest API. TLS verification is always on."""

import ssl

import httpx

from cloudguard_agent import SCHEMA_VERSION, __version__
from cloudguard_agent.config import AgentConfig


class SendError(Exception):
    """Base class; `retryable` tells the runner whether to keep the batch."""

    retryable = True


class AuthRejected(SendError):
    """401/403: key wrong or revoked. Retry slowly; an admin may rotate the key."""


class BatchRejected(SendError):
    """400/413/422: the payload itself is invalid. Drop it, retrying cannot help."""

    retryable = False


class ApiClient:
    def __init__(self, cfg: AgentConfig, transport: httpx.BaseTransport | None = None) -> None:
        verify: ssl.SSLContext | bool = True
        if cfg.ca_cert:
            verify = ssl.create_default_context(cafile=cfg.ca_cert)
        self._http = httpx.Client(
            base_url=cfg.server_url,
            timeout=cfg.timeout,
            verify=verify,
            transport=transport,
            trust_env=False,  # agents talk to the CloudGuard server directly, never via env proxies
            headers={
                "Authorization": f"Bearer {cfg.api_key}",
                "User-Agent": f"cloudguard-agent/{__version__}",
            },
        )

    def close(self) -> None:
        self._http.close()

    def send_metrics(self, host: dict, samples: list[dict]) -> dict:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "agent_version": __version__,
            "host": host,
            "samples": samples,
        }
        return self._post("/api/v1/ingest/metrics", payload)

    def send_assessment(self, assessment: dict) -> dict:
        return self._post("/api/v1/ingest/assessments", assessment)

    def send_events(self, events: list[dict]) -> dict:
        payload = {"schema_version": SCHEMA_VERSION, "agent_version": __version__, "events": events}
        return self._post("/api/v1/ingest/events", payload)

    def _post(self, path: str, payload: dict) -> dict:
        try:
            r = self._http.post(path, json=payload)
        except httpx.HTTPError as exc:
            raise SendError(f"network error: {type(exc).__name__}") from None
        if r.status_code == 200:
            return r.json()
        if r.status_code in (401, 403):
            raise AuthRejected(f"credential rejected (HTTP {r.status_code})")
        if r.status_code in (400, 413, 422):
            raise BatchRejected(f"batch rejected (HTTP {r.status_code})")
        raise SendError(f"server error (HTTP {r.status_code})")
