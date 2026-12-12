"""Tests for the request-hardening middleware (CSRF origin and body size)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.config import reset_settings_cache
from app.main import create_app

# --- CSRF origin check ------------------------------------------------------


def test_csrf_rejects_cross_origin_post(
    client: TestClient, admin_headers: dict
) -> None:
    response = client.post(
        "/api/findings/run",
        headers={**admin_headers, "Origin": "https://evil.example.com"},
    )
    assert response.status_code == 403


def test_csrf_allows_same_origin_post(
    client: TestClient, admin_headers: dict
) -> None:
    response = client.post(
        "/api/findings/run",
        headers={**admin_headers, "Origin": "http://testserver"},
    )
    assert response.status_code == 200


def test_csrf_allows_safe_method_with_foreign_origin(
    client: TestClient, admin_headers: dict
) -> None:
    # GET is a safe method: the origin check must not apply.
    response = client.get(
        "/", headers={**admin_headers, "Origin": "https://evil.example.com"}
    )
    assert response.status_code == 200


def test_csrf_rejection_still_has_security_headers(
    client: TestClient, admin_headers: dict
) -> None:
    response = client.post(
        "/api/findings/run",
        headers={**admin_headers, "Origin": "https://evil.example.com"},
    )
    assert response.status_code == 403
    assert response.headers["X-Content-Type-Options"] == "nosniff"


# --- Request body size ------------------------------------------------------


def test_oversized_content_length_rejected(
    client: TestClient, admin_headers: dict, monkeypatch
) -> None:
    monkeypatch.setenv("CVECHK_MAX_REQUEST_BYTES", "1024")
    reset_settings_cache()
    response = client.post(
        "/api/findings/run",
        content=b"x" * 4096,
        headers={**admin_headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 413
    # The security-headers middleware must wrap the rejection too.
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_request_within_limit_is_allowed(
    client: TestClient, admin_headers: dict, monkeypatch
) -> None:
    monkeypatch.setenv("CVECHK_MAX_REQUEST_BYTES", "4096")
    reset_settings_cache()
    response = client.post(
        "/api/findings/run",
        content=b"x" * 16,
        headers={**admin_headers, "Content-Type": "application/json"},
    )
    assert response.status_code == 200


# --- Docs exposure ----------------------------------------------------------


def test_docs_disabled_in_production(monkeypatch) -> None:
    monkeypatch.setenv("CVECHK_ENVIRONMENT", "production")
    reset_settings_cache()
    try:
        app = create_app()
        assert app.docs_url is None
        assert app.openapi_url is None
    finally:
        reset_settings_cache()


def test_docs_enabled_in_development(monkeypatch) -> None:
    monkeypatch.setenv("CVECHK_ENVIRONMENT", "development")
    reset_settings_cache()
    try:
        app = create_app()
        assert app.docs_url == "/api/docs"
        assert app.openapi_url == "/api/openapi.json"
    finally:
        reset_settings_cache()
