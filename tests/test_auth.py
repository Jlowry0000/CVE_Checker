"""Tests for authentication primitives and authorization enforcement."""

from __future__ import annotations

import base64
import json

from fastapi.testclient import TestClient

from app.auth import parse_client_principal
from app.config import get_settings, reset_settings_cache
from app.db import Base, configure_engine, get_engine, reset_engine
from app.main import create_app


def _encode(payload: dict) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def test_parse_principal_extracts_roles_and_name() -> None:
    header = _encode(
        {
            "claims": [
                {"typ": "roles", "val": "Admin"},
                {"typ": "roles", "val": "Viewer"},
                {"typ": "preferred_username", "val": "user@example.com"},
            ]
        }
    )
    principal = parse_client_principal(header)
    assert principal is not None
    assert principal.has_role("Admin")
    assert principal.has_role("Viewer")
    assert principal.name == "user@example.com"


def test_parse_principal_malformed_returns_none() -> None:
    assert parse_client_principal(None) is None
    assert parse_client_principal("!!!not-base64!!!") is None
    assert parse_client_principal(base64.b64encode(b"not-json").decode()) is None


def test_me_dev_defaults_to_admin(client: TestClient) -> None:
    response = client.get("/api/me")
    assert response.status_code == 200
    body = response.json()
    assert body["is_admin"] is True
    assert body["is_viewer"] is True


def test_admin_endpoint_forbidden_for_viewer(client: TestClient, viewer_headers: dict) -> None:
    response = client.post("/api/refresh", headers=viewer_headers)
    assert response.status_code == 403


def test_unauthorized_when_dev_auth_disabled(monkeypatch) -> None:
    monkeypatch.setenv("CVECHK_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("CVECHK_AUTO_CREATE_SCHEMA", "true")
    monkeypatch.setenv("CVECHK_DEV_AUTH_ENABLED", "false")
    monkeypatch.setenv("CVECHK_ENVIRONMENT", "test")
    reset_settings_cache()
    reset_engine()
    configure_engine(get_settings().database_url)
    Base.metadata.create_all(bind=get_engine())
    try:
        app = create_app()
        with TestClient(app) as test_client:
            assert test_client.get("/api/me").status_code == 401
            # Health endpoints must stay public.
            assert test_client.get("/healthz").status_code == 200
    finally:
        reset_engine()
        reset_settings_cache()
