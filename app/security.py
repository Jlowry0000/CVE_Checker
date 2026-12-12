"""Security helpers: HTML sanitization, security headers, and upload validation.

These functions implement the application-level controls described in
``docs/security.md``:

* Third-party advisory HTML is sanitized with an allowlist before it is ever
  rendered (prevents stored XSS from the upstream source).
* Responses receive a strict set of security headers.
* Uploaded inventory CSVs are validated for size, encoding, row count, and
  expected columns before being persisted.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import re
import socket
from urllib.parse import urlparse

import bleach

# ---------------------------------------------------------------------------
# HTML sanitization
#
# The advisory body is third-party content, so it is rendered through an
# allowlist: only known-safe tags/attributes survive. Everything else (script,
# style, event handlers, iframes, ...) is stripped by bleach.
# ---------------------------------------------------------------------------

ALLOWED_TAGS = [
    "p", "br", "hr", "ul", "ol", "li", "strong", "em", "b", "i", "u", "s",
    "a", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "code", "pre",
    "table", "thead", "tbody", "tr", "th", "td", "caption", "sup", "sub",
    "span", "div", "dl", "dt", "dd",
]

#: Attributes permitted per tag (``*`` would mean all tags).
ALLOWED_ATTRIBUTES: dict[str, list[str]] = {
    "a": ["href", "title", "rel"],
    "span": ["class"],
    "div": ["class"],
    "td": ["colspan", "rowspan"],
    "th": ["colspan", "rowspan"],
}

#: URL schemes allowed in ``href`` attributes.
ALLOWED_PROTOCOLS = ["http", "https", "mailto"]


def sanitize_html(raw: str | None) -> str:
    """Return ``raw`` HTML stripped down to a safe allowlist.

    Any script, style, event handler, or disallowed tag/attribute is removed.
    """
    if not raw:
        return ""
    cleaned = bleach.clean(
        raw,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        protocols=ALLOWED_PROTOCOLS,
        strip=True,
        strip_comments=True,
    )
    return cleaned


_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"[ \t\r\f\v]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")


def html_to_text(raw: str | None) -> str:
    """Convert advisory HTML to plain text (used for extraction/matching).

    A lightweight converter (no parser dependency): it drops script/style
    content, turns block boundaries into newlines, strips remaining tags, and
    decodes the handful of entities the advisory feed uses.
    """
    if not raw:
        return ""
    # Remove script/style including their contents.
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", raw)
    # Preserve line structure for block-level elements.
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|li|div|h[1-6]|tr)>", "\n", text)
    # Strip everything else.
    text = _TAG_RE.sub(" ", text)
    # Decode common HTML entities.
    text = (
        text.replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
    )
    # Collapse whitespace but keep paragraph breaks.
    text = _WS_RE.sub(" ", text)
    text = _MULTI_NL_RE.sub("\n\n", text)
    return text.strip()


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    # Allows self-hosted assets only. Inline styles are used by the simple UI.
    "Content-Security-Policy": (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    ),
    # Only meaningful over HTTPS; harmless otherwise.
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


def apply_security_headers(headers: dict[str, str]) -> None:
    """Merge :data:`SECURITY_HEADERS` into a mutable header mapping."""
    headers.update(SECURITY_HEADERS)


# ---------------------------------------------------------------------------
# Outbound URL validation (SSRF protection)
# ---------------------------------------------------------------------------


class OutboundUrlError(ValueError):
    """Raised when an outbound URL fails SSRF validation."""


def validate_outbound_url(
    url: str,
    allowlist: tuple[str, ...] | list[str] = (),
    *,
    resolve: bool = True,
) -> str:
    """Validate a user-supplied outbound URL and return it unchanged.

    Enforces:

    * HTTPS only.
    * The host must be in ``allowlist`` when the allowlist is non-empty.
    * When ``resolve`` is true, the host must not resolve to a private,
      loopback, link-local, reserved, or otherwise non-global address.

    Raises :class:`OutboundUrlError` on any failure.
    """
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise OutboundUrlError("Only HTTPS URLs are allowed.")
    host = parsed.hostname
    if not host:
        raise OutboundUrlError("URL does not contain a host.")
    if allowlist and host not in allowlist:
        raise OutboundUrlError(f"Host '{host}' is not in the allowlist.")

    if resolve:
        try:
            infos = socket.getaddrinfo(
                host, parsed.port or 443, proto=socket.IPPROTO_TCP
            )
        except socket.gaierror as exc:
            raise OutboundUrlError(f"Could not resolve host '{host}'.") from exc
        if not infos:
            raise OutboundUrlError(f"Host '{host}' did not resolve.")
        for info in infos:
            address = info[4][0]
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            if not ip.is_global:
                raise OutboundUrlError(
                    "URL resolves to a non-public address, which is not allowed."
                )
    return url


# ---------------------------------------------------------------------------
# Inventory CSV validation
# ---------------------------------------------------------------------------

#: Canonical field -> accepted header aliases, in deterministic preference
#: order with the canonical name first. Tuples (not sets) so identical headers
#: always resolve to the same column.
COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "product": ("product", "name", "application", "software", "app", "program"),
    "version": ("version", "ver", "release"),
    "vendor": ("vendor", "publisher", "manufacturer", "supplier"),
    "hostname": ("hostname", "host", "device", "computer", "machine"),
    "asset_id": ("asset_id", "assetid", "asset", "id", "serial", "serial_number"),
    "notes": ("notes", "note", "comment", "comments", "description"),
}

REQUIRED_FIELDS = {"product"}

#: Maximum length of each canonical field (mirrors the model column widths).
MAX_FIELD_LENGTHS: dict[str, int] = {
    "product": 255,
    "version": 128,
    "vendor": 128,
    "hostname": 255,
    "asset_id": 128,
    "notes": 2000,
}


class UploadValidationError(ValueError):
    """Raised when an uploaded inventory file fails validation."""


def _resolve_header_map(fieldnames: list[str]) -> dict[str, str]:
    """Map canonical field names to the actual headers present in the file.

    Aliases are checked in a fixed order (canonical name first), so identical
    headers always resolve to the same canonical column.
    """
    lower_to_actual = {name.strip().lower(): name for name in fieldnames if name}
    resolved: dict[str, str] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lower_to_actual:
                resolved[canonical] = lower_to_actual[alias]
                break
    return resolved


def _validate_field_lengths(row: dict[str, str], index: int) -> None:
    """Reject a row whose fields exceed the column limits (mirrors the model)."""
    for field, limit in MAX_FIELD_LENGTHS.items():
        value = row.get(field)
        if value and len(value) > limit:
            raise UploadValidationError(
                f"Row {index} field '{field}' exceeds the maximum length of {limit}."
            )


def parse_inventory_csv(
    data: bytes,
    *,
    max_bytes: int,
    max_rows: int,
) -> list[dict[str, str]]:
    """Validate and parse an inventory CSV into canonical row dictionaries.

    Raises :class:`UploadValidationError` on any problem so the caller can
    return a clean 400 response.
    """
    if not data:
        raise UploadValidationError("Uploaded file is empty.")
    if len(data) > max_bytes:
        raise UploadValidationError(
            f"File exceeds the {max_bytes} byte limit."
        )

    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:  # pragma: no cover - defensive
        raise UploadValidationError("File must be UTF-8 encoded CSV.") from exc

    reader = csv.DictReader(io.StringIO(text))
    try:
        fieldnames = list(reader.fieldnames or [])
        if not fieldnames:
            raise UploadValidationError("CSV has no header row.")

        header_map = _resolve_header_map(fieldnames)
        missing = REQUIRED_FIELDS - set(header_map)
        if missing:
            raise UploadValidationError(
                "CSV is missing required column(s): "
                + ", ".join(sorted(missing))
                + ". Expected a 'product' column."
            )

        rows: list[dict[str, str]] = []
        for index, raw_row in enumerate(reader, start=2):
            if len(rows) >= max_rows:
                raise UploadValidationError(
                    f"File exceeds the maximum of {max_rows} data rows."
                )
            row = {
                canonical: (raw_row.get(header) or "").strip()
                for canonical, header in header_map.items()
            }
            if not row.get("product"):
                # Skip blank lines silently, but reject rows with data and no product.
                if any(v for v in raw_row.values() if v):
                    raise UploadValidationError(
                        f"Row {index} has no product value."
                    )
                continue
            _validate_field_lengths(row, index)
            row["_row_number"] = str(index)
            rows.append(row)
    except csv.Error as exc:
        # e.g. a field larger than the parser's limit, or malformed quoting.
        raise UploadValidationError(
            "CSV could not be parsed; it may contain an oversized field or "
            "malformed quoting."
        ) from exc

    if not rows:
        raise UploadValidationError("CSV contains no data rows.")
    return rows
