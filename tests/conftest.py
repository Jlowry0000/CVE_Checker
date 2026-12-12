"""Shared pytest fixtures.

Each test gets an isolated in-memory SQLite database and a fresh settings cache
so that environment overrides never leak between tests.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import models  # noqa: F401  (register ORM models)
from app.config import get_settings, reset_settings_cache
from app.db import (
    Base,
    configure_engine,
    get_engine,
    get_session_factory,
    reset_engine,
)
from app.main import create_app

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def make_principal_header(
    name: str = "admin@example.com",
    roles: tuple[str, ...] = ("Admin", "Viewer"),
) -> str:
    """Build a base64 Easy Auth ``X-MS-CLIENT-PRINCIPAL`` header value."""
    claims = [{"typ": "preferred_username", "val": name}]
    claims += [{"typ": "roles", "val": role} for role in roles]
    payload = {"auth_typ": "aad", "claims": claims}
    return base64.b64encode(json.dumps(payload).encode()).decode()


@pytest.fixture()
def settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[object]:
    """Configure an isolated in-memory database and default dev settings."""
    monkeypatch.setenv("CVECHK_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("CVECHK_AUTO_CREATE_SCHEMA", "true")
    monkeypatch.setenv("CVECHK_DEV_AUTH_ENABLED", "true")
    monkeypatch.setenv("CVECHK_DEV_AUTH_ROLES", "Admin,Viewer")
    monkeypatch.setenv("CVECHK_ENVIRONMENT", "test")
    monkeypatch.setenv("CVECHK_LLM_ENABLED", "false")

    reset_settings_cache()
    reset_engine()
    resolved = get_settings()
    configure_engine(resolved.database_url)
    Base.metadata.create_all(bind=get_engine())
    try:
        yield resolved
    finally:
        Base.metadata.drop_all(bind=get_engine())
        reset_engine()
        reset_settings_cache()


@pytest.fixture()
def session(settings: object) -> Iterator[object]:
    """A database session bound to the test engine."""
    db = get_session_factory()()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def client(settings: object) -> Iterator[TestClient]:
    """A FastAPI test client with lifespan events executed."""
    app = create_app()
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def principal_header():
    """Factory returning an auth header mapping for the given roles."""

    def _make(
        name: str = "admin@example.com",
        roles: tuple[str, ...] = ("Admin", "Viewer"),
    ) -> dict[str, str]:
        return {"X-MS-CLIENT-PRINCIPAL": make_principal_header(name, roles)}

    return _make


@pytest.fixture()
def admin_headers() -> dict[str, str]:
    return {
        "X-MS-CLIENT-PRINCIPAL": make_principal_header(
            "admin@example.com", ("Admin", "Viewer")
        )
    }


@pytest.fixture()
def viewer_headers() -> dict[str, str]:
    return {"X-MS-CLIENT-PRINCIPAL": make_principal_header("viewer@example.com", ("Viewer",))}


@pytest.fixture()
def sample_records() -> list[dict]:
    data = json.loads((FIXTURES_DIR / "sample_threats.json").read_text())
    return data["response"]
