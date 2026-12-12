"""Findings (CVE <-> inventory matches) endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import Principal, require_admin, require_viewer
from ..db import get_db
from ..models import Finding
from ..schemas import FindingOut, MessageResponse
from ..services.matching import run_matching

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.post("/run", response_model=MessageResponse)
def run_match(
    request: Request,
    list_id: int | None = Query(default=None, ge=1, le=2_147_483_647),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> MessageResponse:
    """Run the matching engine (Admin only)."""
    result = run_matching(db, list_id=list_id)
    audit.record(
        db,
        actor=principal.name,
        action="findings.run",
        target=f"list:{list_id}" if list_id else "active",
        detail=result,
        client_ip=request.client.host if request.client else None,
    )
    return MessageResponse(
        message=(
            f"Matched {result['cves']} CVEs against {result['items']} inventory "
            f"items: {result['created']} new, {result['updated']} updated."
        )
    )


@router.get("", response_model=list[FindingOut])
def list_findings(
    needs_review: bool | None = Query(default=None),
    list_id: int | None = Query(default=None, ge=1, le=2_147_483_647),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=2_147_483_647),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> list[Finding]:
    """List findings, highest confidence first."""
    stmt = select(Finding).order_by(Finding.confidence.desc(), Finding.id.desc())
    if needs_review is not None:
        stmt = stmt.where(Finding.needs_review.is_(needs_review))
    if list_id is not None:
        stmt = stmt.where(Finding.list_id == list_id)
    stmt = stmt.limit(limit).offset(offset)
    return list(db.scalars(stmt).all())
