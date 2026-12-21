from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration. Every value can be overridden by a CLOUDGUARD_* env var."""

    model_config = SettingsConfigDict(env_prefix="CLOUDGUARD_", extra="ignore")

    database_url: str = "postgresql+psycopg://cloudguard@localhost:5432/cloudguard"

    # Dashboard sessions
    session_ttl_hours: int = 12
    cookie_secure: bool = True
    login_max_failures: int = 5
    login_lockout_seconds: int = 300

    # Monitoring
    agent_interval_seconds: int = 30
    offline_after_seconds: int = 90
    max_future_skew_seconds: int = 120
    max_sample_age_hours: int = 24
    max_batch_samples: int = 200

    # Security (Batch 2)
    max_batch_events: int = 500
    max_evidence_bytes: int = 16384
    # An assessment older than this is "stale": shown as such, and never opens or clears alerts.
    # Default = 3 missed runs of the agent's 15-minute assessment interval.
    assessment_stale_seconds: int = 2700
    event_retention_days: int = 30
    assessment_retention_days: int = 30

    # Worker
    alert_eval_interval_seconds: int = 15
    metric_retention_days: int = 14
    retention_interval_seconds: int = 3600

    log_level: str = "INFO"


@lru_cache
def get_settings() -> Settings:
    return Settings()
