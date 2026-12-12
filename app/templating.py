"""Jinja2 template environment and custom filters."""

from __future__ import annotations

from pathlib import Path

from fastapi.templating import Jinja2Templates
from markupsafe import Markup

from .security import sanitize_html

TEMPLATES_DIR = Path(__file__).parent / "templates"

templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def _sanitize(value: str | None) -> Markup:
    """Sanitize third-party HTML and mark it safe for rendering.

    The value is passed through :func:`app.security.sanitize_html` (an allowlist
    sanitizer) before being marked safe, so the ``Markup`` call is intentional.
    """
    return Markup(sanitize_html(value))  # nosec B704  # noqa: S704


templates.env.filters["sanitize_html"] = _sanitize
