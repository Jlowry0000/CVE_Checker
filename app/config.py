"""Application configuration.

All settings are read from environment variables prefixed with ``CVECHK_`` (or a
local ``.env`` file). See ``.env.example`` for the full list.

Security notes
--------------
* ``cyber_api_url`` is the single upstream the ingestion service is allowed to
  call. It is validated against ``upstream_host_allowlist`` before every fetch
  to prevent server-side request forgery (SSRF).
* ``dev_auth_enabled`` defaults to ``False`` (secure by default) and must be
  explicitly enabled for local development. It lets a developer act as a fixed
  principal without Entra ID, so it is refused in production regardless of the
  setting.
* ``max_request_bytes`` caps the size of any request body the app will accept.
"""

from __future__ import annotations

from functools import lru_cache

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Strongly typed application settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="CVECHK_",
        extra="ignore",
        case_sensitive=False,
    )

    # --- General ---------------------------------------------------------
    app_name: str = "CVE Checker"
    environment: str = "development"
    debug: bool = False
    auto_create_schema: bool = True
    # Reject any request whose Content-Length exceeds this (12 MiB default).
    # Guards against memory-exhaustion from oversized request bodies.
    max_request_bytes: int = 12 * 1024 * 1024

    # --- Database --------------------------------------------------------
    # Defaults to a local SQLite file so the app runs with zero setup. In Azure
    # this is set to a PostgreSQL URL, e.g.
    #   postgresql+psycopg://user:pass@host:5432/cvechecker?sslmode=require
    database_url: str = "sqlite+pysqlite:///./cve_checker.db"

    # --- Upstream data source -------------------------------------------
    cyber_api_url: str = "https://www.cyber.gc.ca/api/cccs/threats/v1/get"
    upstream_host_allowlist: tuple[str, ...] = ("www.cyber.gc.ca",)
    http_timeout_seconds: float = 30.0
    http_max_response_bytes: int = 64 * 1024 * 1024  # 64 MiB guard rail
    refresh_interval_hours: int = 1

    # --- Uploads ---------------------------------------------------------
    upload_max_bytes: int = 10 * 1024 * 1024  # 10 MiB
    upload_max_rows: int = 100_000
    # Hosts allowed when importing an inventory from a URL. Empty means any
    # public HTTPS host is permitted (private/loopback addresses are always
    # blocked — see app.security.validate_outbound_url).
    inventory_url_allowlist: tuple[str, ...] = ()

    # --- Authentication / authorization ---------------------------------
    # Secure by default: dev auth must be explicitly enabled locally.
    dev_auth_enabled: bool = False
    dev_auth_user: str = "dev@example.com"
    dev_auth_roles: str = "Admin,Viewer"
    admin_role: str = "Admin"
    viewer_role: str = "Viewer"

    # --- Optional LLM enrichment ----------------------------------------
    llm_enabled: bool = False
    azure_openai_endpoint: str | None = None
    azure_openai_api_key: str | None = None
    azure_openai_deployment: str | None = None
    azure_openai_api_version: str = "2024-06-01"
    llm_timeout_seconds: float = 60.0

    # --- Matching --------------------------------------------------------
    fuzzy_match_threshold: float = 0.86

    @field_validator("upstream_host_allowlist", "inventory_url_allowlist", mode="before")
    @classmethod
    def _split_allowlist(cls, value: object) -> object:
        """Allow comma-separated env values for host allowlists."""
        if isinstance(value, str):
            return tuple(part.strip() for part in value.split(",") if part.strip())
        return value

    @property
    def dev_role_set(self) -> set[str]:
        """Roles granted to the developer principal when dev auth is on."""
        return {part.strip() for part in self.dev_auth_roles.split(",") if part.strip()}

    @property
    def is_production(self) -> bool:
        """Whether the environment is production (``production`` or ``prod``)."""
        return self.environment.lower() in {"production", "prod"}


@lru_cache
def get_settings() -> Settings:
    """Return a cached :class:`Settings` instance."""
    return Settings()


def reset_settings_cache() -> None:
    """Clear the settings cache (used by tests)."""
    get_settings.cache_clear()
