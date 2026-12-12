"""Tests for schema-drift detection and database error handling.

These guard against the failure mode where a database created by an older
version is missing a column: the app should report a clear 503 (not a bare 500)
and the startup check should flag the drift.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.config import get_settings, reset_settings_cache
from app.db import (
    Base,
    configure_engine,
    get_engine,
    reset_engine,
    schema_problems,
)
from app.main import create_app, database_error_handler


def _operational_error() -> OperationalError:
    return OperationalError("SELECT 1", {}, Exception("no such column: matched_count"))


def test_schema_problems_empty_when_current(settings) -> None:
    assert schema_problems() == []


def test_schema_problems_detects_missing_column(settings) -> None:
    with get_engine().begin() as conn:
        conn.execute(text("ALTER TABLE refresh_run DROP COLUMN matched_count"))
    problems = schema_problems()
    assert any("matched_count" in problem for problem in problems)


def test_database_error_handler_api_returns_503_json() -> None:
    request = SimpleNamespace(url=SimpleNamespace(path="/api/cves"))
    response = asyncio.run(database_error_handler(request, _operational_error()))
    assert response.status_code == 503
    assert b"alembic upgrade head" in response.body


def test_database_error_handler_ui_returns_503_html() -> None:
    request = SimpleNamespace(url=SimpleNamespace(path="/"))
    response = asyncio.run(database_error_handler(request, _operational_error()))
    assert response.status_code == 503
    assert b"Database error" in response.body


def test_ui_returns_503_on_schema_drift(monkeypatch) -> None:
    """A UI page with a stale schema returns 503, not a bare 500."""
    monkeypatch.setenv("CVECHK_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("CVECHK_AUTO_CREATE_SCHEMA", "true")
    monkeypatch.setenv("CVECHK_DEV_AUTH_ENABLED", "true")
    monkeypatch.setenv("CVECHK_ENVIRONMENT", "test")
    reset_settings_cache()
    reset_engine()
    configure_engine(get_settings().database_url)
    Base.metadata.create_all(bind=get_engine())
    try:
        with get_engine().begin() as conn:
            conn.execute(text("ALTER TABLE refresh_run DROP COLUMN matched_count"))
        app = create_app()
        # raise_server_exceptions=False so the registered handler's response is
        # returned instead of the exception being re-raised by the test client.
        with TestClient(app, raise_server_exceptions=False) as client:
            response = client.get("/")
            assert response.status_code == 503
            assert "Database error" in response.text
    finally:
        reset_engine()
        reset_settings_cache()
