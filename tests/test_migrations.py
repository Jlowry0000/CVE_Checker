"""Verify the Alembic migrations produce a schema matching the ORM models.

This is the highest-leverage safety test: it fails whenever a model change is
not accompanied by a migration (or a migration drifts from the models), which
is exactly the class of bug the startup schema check only warns about.
"""

from __future__ import annotations

from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine

from alembic import command
from app import models  # noqa: F401  (register models on Base.metadata)
from app.config import reset_settings_cache
from app.db import Base


def test_migrations_match_metadata(tmp_path, monkeypatch) -> None:
    db_path = tmp_path / "migration_test.db"
    url = f"sqlite+pysqlite:///{db_path}"
    # alembic/env.py reads the URL from application settings, so point settings
    # at the throwaway database and clear the cache.
    monkeypatch.setenv("CVECHK_DATABASE_URL", url)
    reset_settings_cache()
    try:
        config = Config("alembic.ini")
        config.set_main_option("script_location", "alembic")
        config.set_main_option("sqlalchemy.url", url)
        command.upgrade(config, "head")

        engine = create_engine(url)
        try:
            with engine.connect() as connection:
                context = MigrationContext.configure(
                    connection, opts={"compare_type": True}
                )
                diff = compare_metadata(context, Base.metadata)
        finally:
            engine.dispose()
    finally:
        reset_settings_cache()

    assert diff == [], f"migrations drifted from models: {diff}"
