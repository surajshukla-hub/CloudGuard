"""Upgrade path: Batch 1 data must survive 0001 -> 0002 untouched."""

import os

from alembic.config import Config
from sqlalchemy import text

from alembic import command
from app.db import get_engine
from tests.conftest import BACKEND_DIR


def _cfg() -> Config:
    cfg = Config(os.path.join(BACKEND_DIR, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(BACKEND_DIR, "alembic"))
    return cfg


def test_upgrade_from_batch1_preserves_data():
    cfg = _cfg()
    command.downgrade(cfg, "0001")
    try:
        with get_engine().begin() as c:
            c.execute(
                text(
                    "INSERT INTO servers (id, name, api_key_prefix, api_key_hash) "
                    "VALUES ('00000000-0000-0000-0000-000000000001', 'legacy', 'abcdef0123', 'h')"
                )
            )
            c.execute(
                text(
                    "INSERT INTO metric_samples (server_id, sample_id, collected_at, received_at, "
                    "cpu_pct, mem_pct, disk_root_pct) VALUES ('00000000-0000-0000-0000-000000000001',"
                    " gen_random_uuid(), now(), now(), 1, 2, 3)"
                )
            )
            c.execute(
                text(
                    "INSERT INTO alerts (rule_id, server_id, fingerprint, severity, title, message, "
                    "opened_at) SELECT id, '00000000-0000-0000-0000-000000000001', 'x', 'warning', "
                    "'t', 'm', now() FROM alert_rules WHERE key = 'cpu_high'"
                )
            )
        command.upgrade(cfg, "head")
        with get_engine().connect() as c:
            assert c.execute(text("SELECT count(*) FROM metric_samples")).scalar() == 1
            assert c.execute(text("SELECT name, service_allowlist FROM servers")).one() == (
                "legacy",
                None,
            )
            assert c.execute(text("SELECT subject FROM alerts")).scalar() is None
            keys = {r[0] for r in c.execute(text("SELECT key FROM alert_rules"))}
            assert {"cpu_high", "ssh_bruteforce", "check_failed"} <= keys
    finally:
        command.upgrade(cfg, "head")
        with get_engine().begin() as c:
            c.execute(text("TRUNCATE alerts, metric_samples, servers CASCADE"))
