"""Inventory ("MS list") upload, URL import, and management endpoints."""

from __future__ import annotations

import logging

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import audit
from ..auth import Principal, require_admin, require_viewer
from ..config import get_settings
from ..db import get_db
from ..models import InventoryItem, InventoryList
from ..schemas import InventoryFromUrl, InventoryItemOut, InventoryListOut
from ..security import OutboundUrlError, UploadValidationError
from ..services import matching
from ..services.inventory import (
    InventoryFetchError,
    create_inventory,
    fetch_inventory_bytes,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/inventory", tags=["inventory"])


def _client_ip(request: Request) -> str | None:
    """Return the request's client IP address, or ``None`` when unavailable."""
    return request.client.host if request.client else None


def _audit_and_match(
    db: Session,
    request: Request,
    principal: Principal,
    inventory: InventoryList,
    *,
    action: str,
    detail: dict,
) -> None:
    """Run matching for a freshly added inventory and write an audit entry."""
    match_result = matching.run_matching(db)
    audit.record(
        db,
        actor=principal.name,
        action=action,
        target=f"list:{inventory.id}",
        detail={**detail, "matched": match_result["created"]},
        client_ip=_client_ip(request),
    )


@router.post(
    "/lists",
    response_model=InventoryListOut,
    status_code=status.HTTP_201_CREATED,
)
async def upload_list(
    request: Request,
    file: UploadFile = File(...),
    name: str = Form(..., min_length=1, max_length=200),
    description: str | None = Form(default=None, max_length=2000),
    deactivate_others: bool = Form(default=True),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> InventoryList:
    """Upload a new software inventory CSV (Admin only)."""
    settings = get_settings()
    # Read at most one byte over the limit so we can reject oversized uploads
    # without buffering an unbounded amount of data.
    data = await file.read(settings.upload_max_bytes + 1)
    try:
        inventory = create_inventory(
            db,
            data=data,
            filename=file.filename,
            name=name,
            description=description,
            uploaded_by=principal.name,
            deactivate_others=deactivate_others,
            settings=settings,
        )
    except UploadValidationError as exc:
        # Client supplied a bad file. Log the detail server-side; return a
        # generic message rather than echoing the exception text.
        logger.warning("Inventory upload rejected: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The uploaded inventory file is invalid.",
        ) from exc

    _audit_and_match(
        db,
        request,
        principal,
        inventory,
        action="inventory.upload",
        detail={"rows": inventory.row_count, "filename": file.filename, "name": name},
    )
    return inventory


@router.post(
    "/lists/from-url",
    response_model=InventoryListOut,
    status_code=status.HTTP_201_CREATED,
)
def upload_list_from_url(
    request: Request,
    payload: InventoryFromUrl,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> InventoryList:
    """Import a software inventory CSV from a URL (Admin only).

    The URL must be HTTPS and resolve to a public address; hosts may be
    restricted further with ``CVECHK_INVENTORY_URL_ALLOWLIST``.
    """
    settings = get_settings()
    try:
        data = fetch_inventory_bytes(payload.url, settings=settings)
    except (OutboundUrlError, InventoryFetchError) as exc:
        # Log the detail (host/URL) server-side; return a generic message.
        logger.warning("Inventory URL import rejected: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The inventory URL could not be used.",
        ) from exc

    try:
        inventory = create_inventory(
            db,
            data=data,
            filename=payload.url,
            name=payload.name,
            description=payload.description,
            uploaded_by=principal.name,
            deactivate_others=payload.deactivate_others,
            settings=settings,
        )
    except UploadValidationError as exc:
        logger.warning("Inventory URL import rejected: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The uploaded inventory file is invalid.",
        ) from exc

    _audit_and_match(
        db,
        request,
        principal,
        inventory,
        action="inventory.import_url",
        detail={"rows": inventory.row_count, "url": payload.url, "name": payload.name},
    )
    return inventory


@router.get("/lists", response_model=list[InventoryListOut])
def list_lists(
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> list[InventoryList]:
    """List all uploaded inventories, newest first."""
    stmt = select(InventoryList).order_by(InventoryList.id.desc())
    return list(db.scalars(stmt).all())


@router.get("/lists/{list_id}/items", response_model=list[InventoryItemOut])
def list_items(
    list_id: int = Path(ge=1, le=2_147_483_647),
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0, le=2_147_483_647),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> list[InventoryItem]:
    """List items within an inventory."""
    if db.get(InventoryList, list_id) is None:
        raise HTTPException(status_code=404, detail="Inventory not found.")
    stmt = (
        select(InventoryItem)
        .where(InventoryItem.list_id == list_id)
        .order_by(InventoryItem.id)
        .limit(limit)
        .offset(offset)
    )
    return list(db.scalars(stmt).all())


@router.post("/lists/{list_id}/activate", response_model=InventoryListOut)
def activate_list(
    request: Request,
    list_id: int = Path(ge=1, le=2_147_483_647),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> InventoryList:
    """Make an inventory the active one used for matching (Admin only)."""
    inventory = db.get(InventoryList, list_id)
    if inventory is None:
        raise HTTPException(status_code=404, detail="Inventory not found.")
    db.execute(update(InventoryList).values(is_active=False))
    inventory.is_active = True
    db.commit()
    db.refresh(inventory)
    audit.record(
        db,
        actor=principal.name,
        action="inventory.activate",
        target=f"list:{list_id}",
        client_ip=_client_ip(request),
    )
    return inventory


@router.delete("/lists/{list_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_list(
    request: Request,
    list_id: int = Path(ge=1, le=2_147_483_647),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> Response:
    """Delete an inventory and its items/findings (Admin only)."""
    inventory = db.get(InventoryList, list_id)
    if inventory is None:
        raise HTTPException(status_code=404, detail="Inventory not found.")
    db.delete(inventory)
    db.commit()
    audit.record(
        db,
        actor=principal.name,
        action="inventory.delete",
        target=f"list:{list_id}",
        client_ip=_client_ip(request),
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
