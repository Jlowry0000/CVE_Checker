"""FastAPI application factory and entrypoint."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request, status
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .config import get_settings
from .db import create_all, schema_problems
from .logging_config import configure_logging
from .routers import account, cves, findings, health, inventory, refresh, ui
from .security import apply_security_headers
from .templating import templates

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
FAVICON_PATH = STATIC_DIR / "favicon.ico"

#: Methods that do not change state and therefore skip the CSRF origin check.
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

#: 413 status constant. Newer Starlette renamed it; fall back to the old name so
#: the app runs across the full supported version range.
HTTP_413 = (
    getattr(status, "HTTP_413_CONTENT_TOO_LARGE", None)
    or status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
)

_DB_ERROR_HTML = (
    "<!doctype html><html><head><meta charset='utf-8'>"
    "<title>Service unavailable</title></head><body "
    "style=\"font-family:system-ui;max-width:40rem;margin:3rem auto;color:#333\">"
    "<h1 style=\"color:#26374a\">Database error</h1>"
    "<p>The application could not read from the database. This usually means the "
    "schema is out of date.</p>"
    "<p>Run <code>alembic upgrade head</code> against the database, then retry.</p>"
    "</body></html>"
)


async def database_error_handler(request: Request, exc: Exception) -> Response:
    """Return a clear message for database errors instead of a bare 500."""
    logger.exception("Database error handling %s", request.url.path)
    if request.url.path.startswith("/api"):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": (
                    "Database error. The schema may be out of date; run "
                    "'alembic upgrade head'."
                )
            },
        )
    return HTMLResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=_DB_ERROR_HTML
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Startup/shutdown hook: configure logging and verify the schema."""
    settings = get_settings()
    configure_logging("DEBUG" if settings.debug else "INFO")
    if settings.dev_auth_enabled:
        # Loud warning: with dev auth on, any caller is treated as a privileged
        # principal. It is refused in production (see app.auth) but is easy to
        # leave on by accident, so make it very visible in the logs.
        logger.warning(
            "DEV AUTH IS ENABLED: requests without an Entra ID principal are "
            "treated as '%s' with roles %s. Do not enable this in production.",
            settings.dev_auth_user,
            sorted(settings.dev_role_set),
        )
    if settings.is_production and not settings.inventory_url_allowlist:
        logger.warning(
            "Production has an empty inventory URL allowlist; URL-based "
            "inventory import is disabled until one is configured."
        )
    if settings.auto_create_schema:
        # Convenience for dev/tests. In production, run Alembic instead.
        create_all()
        logger.info("Database schema ensured")
    # Warn (rather than fail) if the live schema is behind the models, so an
    # operator gets a clear signal in the logs.
    problems = schema_problems()
    if problems:
        logger.warning(
            "Database schema is out of date (%s). Run 'alembic upgrade head'.",
            "; ".join(problems),
        )
    logger.info("Starting %s v%s (%s)", settings.app_name, __version__, settings.environment)
    yield
    logger.info("Shutting down")


def create_app() -> FastAPI:
    """Build and configure the FastAPI application."""
    settings = get_settings()
    # Interactive docs and the OpenAPI schema are useful in development but
    # expose the full API surface, so they are disabled in production.
    docs_url = None if settings.is_production else "/api/docs"
    openapi_url = None if settings.is_production else "/api/openapi.json"
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=None,
        openapi_url=openapi_url,
    )

    @app.middleware("http")
    async def limit_request_body(request: Request, call_next):  # noqa: ANN001
        """Reject requests whose declared body exceeds the configured maximum.

        A cheap early guard against memory-exhaustion: we trust ``Content-Length``
        (a real server enforces it against the actual body) and reject oversized
        requests before the body is read into memory.
        """
        declared = request.headers.get("content-length")
        if declared is not None:
            max_bytes = get_settings().max_request_bytes
            try:
                size = int(declared)
            except ValueError:
                size = None
            if size is not None and size > max_bytes:
                logger.warning(
                    "Rejected %s %s: Content-Length %s exceeds the %s byte limit",
                    request.method,
                    request.url.path,
                    declared,
                    max_bytes,
                )
                return JSONResponse(
                    status_code=HTTP_413,
                    content={"detail": "Request body is too large."},
                )
        return await call_next(request)

    @app.middleware("http")
    async def csrf_origin_check(request: Request, call_next):  # noqa: ANN001
        """Reject cross-origin state-changing requests (CSRF defence-in-depth).

        Browsers send ``Origin`` on unsafe requests. When it is present its host
        must match the request's own host; requests with no ``Origin`` (e.g.
        non-browser clients, health probes) are allowed. This complements, and
        does not replace, same-site cookies / antiforgery tokens.
        """
        if request.method not in _SAFE_METHODS:
            origin = request.headers.get("origin")
            if origin:
                origin_host = urlparse(origin).hostname
                request_host = (request.headers.get("host") or "").split(":")[0]
                if not origin_host or origin_host.lower() != request_host.lower():
                    logger.warning(
                        "Rejected cross-origin %s %s (Origin=%s)",
                        request.method,
                        request.url.path,
                        origin,
                    )
                    return JSONResponse(
                        status_code=status.HTTP_403_FORBIDDEN,
                        content={"detail": "Cross-origin request rejected."},
                    )
        return await call_next(request)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):  # noqa: ANN001
        """Add the standard security headers to every response."""
        response = await call_next(request)
        apply_security_headers(response.headers)
        return response

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    # Turn database errors (e.g. a stale schema) into a clear 503.
    app.add_exception_handler(SQLAlchemyError, database_error_handler)

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_router(
        request: Request, exc: StarletteHTTPException
    ) -> Response:
        """Render an HTML error page for non-API 404s; defer otherwise."""
        if (
            exc.status_code == status.HTTP_404_NOT_FOUND
            and not request.url.path.startswith("/api")
        ):
            return templates.TemplateResponse(
                request,
                "error.html",
                {
                    "principal": None,
                    "settings": get_settings(),
                    "status_code": status.HTTP_404_NOT_FOUND,
                    "message": "Page not found.",
                },
                status_code=status.HTTP_404_NOT_FOUND,
            )
        return await http_exception_handler(request, exc)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        """Serve the site icon so browsers do not receive a 404."""
        if FAVICON_PATH.exists():
            return FileResponse(FAVICON_PATH, media_type="image/x-icon")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # Public/health first, then authenticated API routers, then the UI.
    app.include_router(health.router)
    app.include_router(account.router)
    app.include_router(refresh.router)
    app.include_router(cves.router)
    app.include_router(inventory.router)
    app.include_router(findings.router)
    app.include_router(ui.router)
    return app


app = create_app()
