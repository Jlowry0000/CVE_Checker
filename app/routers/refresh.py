"""Manual refresh endpoint and refresh-run history."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..auth import Principal, require_admin, require_viewer
from ..db import get_db
from ..models import RefreshRun
from ..schemas import RefreshRunOut
from ..services.ingest import IngestError, run_ingest

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api", tags=["refresh"])


@router.post("/refresh", response_model=RefreshRunOut)
def manual_refresh(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> RefreshRun:
    """Trigger an immediate ingestion run (Admin only).

    Runs the same code path as the scheduled job, including automatic matching
    when new CVEs are found. An upstream failure maps to 502.
    """
    try:
        run = run_ingest(db, trigger="manual", actor=principal.name)
    except IngestError as exc:
        # Upstream problem (network/format), not a client error. Log the detail
        # server-side and return a generic message so internals do not leak.
        logger.warning("Manual refresh failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Upstream advisory feed is unavailable.",
        ) from exc

    # Record who triggered the refresh and the outcome.
    audit.record(
        db,
        actor=principal.name,
        action="refresh.manual",
        target=f"run:{run.id}",
        detail={"new": run.new_count, "updated": run.updated_count},
        client_ip=request.client.host if request.client else None,
    )
    return run


@router.get("/refresh/runs", response_model=list[RefreshRunOut])
def list_refresh_runs(
    limit: int = Query(default=20, ge=1, le=200),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> list[RefreshRun]:
    """Return the most recent ingestion runs (Viewer or Admin)."""
    stmt = select(RefreshRun).order_by(RefreshRun.id.desc()).limit(limit)
    return list(db.scalars(stmt).all())
