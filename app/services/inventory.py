"""Inventory ("MS list") services: fetching from a URL and persisting lists.

Shared by the file-upload and URL-import endpoints so validation and storage
behave identically. URL fetches are SSRF-protected via
:func:`app.security.validate_outbound_url` (HTTPS only, host allowlist,
non-public addresses blocked) and are size-capped.
"""

from __future__ import annotations

import hashlib

import httpx
from sqlalchemy import update
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings, get_settings
from ..models import InventoryItem, InventoryList
from ..security import parse_inventory_csv, validate_outbound_url


class InventoryFetchError(RuntimeError):
    """Raised when an inventory cannot be fetched from a URL."""


def fetch_inventory_bytes(url: str, *, settings: Settings | None = None) -> bytes:
    """Fetch an inventory CSV from ``url`` with SSRF and size protections."""
    settings = settings or get_settings()
    if settings.is_production and not settings.inventory_url_allowlist:
        # Fail closed: in production, URL import stays disabled until an
        # operator explicitly configures the hosts that may be contacted.
        raise InventoryFetchError(
            "Inventory URL import is disabled: no allowlist is configured."
        )
    # Raises OutboundUrlError (a ValueError) if the URL is unsafe.
    validate_outbound_url(url, settings.inventory_url_allowlist)

    try:
        with httpx.Client(
            timeout=settings.http_timeout_seconds,
            follow_redirects=False,
            headers={
                "User-Agent": f"CVE-Checker/{__version__} (inventory-import)"
            },
        ) as client:
            with client.stream("GET", url) as response:
                response.raise_for_status()
                data = bytearray()
                for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) > settings.upload_max_bytes:
                        raise InventoryFetchError(
                            "Inventory at URL exceeded the size limit."
                        )
    except httpx.HTTPError as exc:
        raise InventoryFetchError(f"Failed to fetch inventory URL: {exc}") from exc
    return bytes(data)


def create_inventory(
    db: Session,
    *,
    data: bytes,
    filename: str | None,
    name: str,
    description: str | None,
    uploaded_by: str | None,
    deactivate_others: bool,
    settings: Settings | None = None,
) -> InventoryList:
    """Validate ``data`` as an inventory CSV and persist it as a new list.

    Raises :class:`app.security.UploadValidationError` on invalid input.
    """
    settings = settings or get_settings()
    rows = parse_inventory_csv(
        data,
        max_bytes=settings.upload_max_bytes,
        max_rows=settings.upload_max_rows,
    )

    if deactivate_others:
        db.execute(update(InventoryList).values(is_active=False))

    inventory = InventoryList(
        name=name,
        description=description,
        source_filename=filename,
        content_sha256=hashlib.sha256(data).hexdigest(),
        uploaded_by=uploaded_by,
        row_count=len(rows),
        is_active=True,
    )
    db.add(inventory)
    db.flush()

    for row in rows:
        db.add(
            InventoryItem(
                list_id=inventory.id,
                row_number=int(row.get("_row_number") or 0),
                product=row.get("product", ""),
                version=row.get("version") or None,
                vendor=row.get("vendor") or None,
                hostname=row.get("hostname") or None,
                asset_id=row.get("asset_id") or None,
                notes=row.get("notes") or None,
                raw=row,
            )
        )
    db.commit()
    db.refresh(inventory)
    return inventory
