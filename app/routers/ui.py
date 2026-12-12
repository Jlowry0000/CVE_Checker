"""Server-rendered UI pages."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..auth import Principal, require_admin, require_viewer
from ..config import get_settings
from ..db import get_db
from ..models import Cve, Finding, InventoryList, RefreshRun, Threat
from ..templating import templates

router = APIRouter(tags=["ui"])


def _stats(db: Session) -> dict[str, int]:
    """Return the headline record counts shown on the dashboard and admin pages."""
    return {
        "cves": db.scalar(select(func.count()).select_from(Cve)) or 0,
        "threats": db.scalar(select(func.count()).select_from(Threat)) or 0,
        "findings": db.scalar(select(func.count()).select_from(Finding)) or 0,
        "needs_review": db.scalar(
            select(func.count()).select_from(Finding).where(Finding.needs_review.is_(True))
        )
        or 0,
        "inventories": db.scalar(select(func.count()).select_from(InventoryList)) or 0,
    }


@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_viewer),
) -> HTMLResponse:
    """Landing page: headline stats and the most recent CVEs."""
    settings = get_settings()
    cves = list(db.scalars(select(Cve).order_by(Cve.id.desc()).limit(25)).all())
    last_run = db.scalar(select(RefreshRun).order_by(RefreshRun.id.desc()).limit(1))
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "principal": principal,
            "settings": settings,
            "stats": _stats(db),
            "cves": cves,
            "last_run": last_run,
        },
    )


@router.get("/cves/{cve_id}", response_class=HTMLResponse)
def cve_detail(
    request: Request,
    cve_id: str,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_viewer),
) -> HTMLResponse:
    """Detail page for a single CVE."""
    cve = db.scalar(select(Cve).where(Cve.cve_id == cve_id.upper()))
    if cve is None:
        # Render a friendly HTML page (not raw JSON) for a missing CVE.
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "principal": principal,
                "settings": get_settings(),
                "status_code": 404,
                "message": "CVE not found.",
            },
            status_code=404,
        )
    findings = list(
        db.scalars(select(Finding).where(Finding.cve_id == cve.id)).all()
    )
    return templates.TemplateResponse(
        request,
        "cve_detail.html",
        {
            "principal": principal,
            "settings": get_settings(),
            "cve": cve,
            "findings": findings,
        },
    )


@router.get("/findings", response_class=HTMLResponse)
def findings_page(
    request: Request,
    needs_review: bool | None = Query(default=None),
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_viewer),
) -> HTMLResponse:
    """Findings overview."""
    stmt = select(Finding).order_by(Finding.confidence.desc(), Finding.id.desc())
    if needs_review is not None:
        stmt = stmt.where(Finding.needs_review.is_(needs_review))
    findings = list(db.scalars(stmt.limit(200)).all())
    return templates.TemplateResponse(
        request,
        "findings.html",
        {
            "principal": principal,
            "settings": get_settings(),
            "findings": findings,
            "needs_review": needs_review,
        },
    )


@router.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    db: Session = Depends(get_db),
    principal: Principal = Depends(require_admin),
) -> HTMLResponse:
    """Admin console: upload inventories, trigger refresh and matching."""
    inventories = list(
        db.scalars(select(InventoryList).order_by(InventoryList.id.desc())).all()
    )
    runs = list(db.scalars(select(RefreshRun).order_by(RefreshRun.id.desc()).limit(10)).all())
    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "principal": principal,
            "settings": get_settings(),
            "inventories": inventories,
            "runs": runs,
            "stats": _stats(db),
        },
    )
