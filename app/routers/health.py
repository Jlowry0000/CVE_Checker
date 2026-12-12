"""Health and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..db import get_db

router = APIRouter(tags=["health"])


@router.get("/healthz")
@router.get("/health")
def healthz() -> dict[str, str]:
    """Liveness probe: process is up.

    Served at both ``/healthz`` and the common ``/health`` alias so that probes
    configured either way succeed.
    """
    return {"status": "ok"}


@router.get("/readyz")
@router.get("/ready")
def readyz(db: Session = Depends(get_db)) -> dict[str, str]:
    """Readiness probe: database is reachable.

    Served at both ``/readyz`` and the common ``/ready`` alias.
    """
    try:
        db.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable.",
        ) from exc
    return {"status": "ready"}
