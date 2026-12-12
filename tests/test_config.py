"""Tests for configuration handling."""

from __future__ import annotations

from app.config import Settings


def test_defaults() -> None:
    settings = Settings(_env_file=None)
    assert settings.cyber_api_url.startswith("https://")
    assert "www.cyber.gc.ca" in settings.upstream_host_allowlist
    assert settings.refresh_interval_hours == 1
    assert settings.admin_role == "Admin"
    assert settings.viewer_role == "Viewer"


def test_dev_auth_disabled_by_default(monkeypatch) -> None:
    """Dev auth must be secure by default (explicitly opt-in)."""
    monkeypatch.delenv("CVECHK_DEV_AUTH_ENABLED", raising=False)
    assert Settings(_env_file=None).dev_auth_enabled is False


def test_max_request_bytes_default() -> None:
    assert Settings(_env_file=None).max_request_bytes == 12 * 1024 * 1024


def test_allowlist_parsed_from_csv() -> None:
    settings = Settings(upstream_host_allowlist="a.example.com, b.example.com", _env_file=None)
    assert settings.upstream_host_allowlist == ("a.example.com", "b.example.com")


def test_dev_role_set() -> None:
    settings = Settings(dev_auth_roles="Admin, Viewer", _env_file=None)
    assert settings.dev_role_set == {"Admin", "Viewer"}


def test_is_production() -> None:
    assert Settings(environment="production", _env_file=None).is_production is True
    assert Settings(environment="development", _env_file=None).is_production is False
