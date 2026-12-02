"""Integration test: Alembic baseline migration applies and reverts cleanly."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect

REPO_ROOT = Path(__file__).resolve().parents[2]
ALEMBIC_INI = REPO_ROOT / "alembic.ini"


def _config(url: str) -> Config:
    cfg = Config(str(ALEMBIC_INI))
    cfg.set_main_option("script_location", str(REPO_ROOT / "backend" / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url)
    return cfg


def test_baseline_upgrade_creates_tables_and_downgrade_drops(tmp_path: Path) -> None:
    db_path = tmp_path / "migr.db"
    url = f"sqlite:///{db_path}"
    cfg = _config(url)

    command.upgrade(cfg, "head")

    engine = create_engine(url)
    tables = set(inspect(engine).get_table_names())
    assert {"devices", "organizations", "users", "metric_rollups"} <= tables
    engine.dispose()

    command.downgrade(cfg, "base")

    engine = create_engine(url)
    remaining = set(inspect(engine).get_table_names())
    engine.dispose()
    # Only alembic's own bookkeeping table should remain.
    assert remaining <= {"alembic_version"}