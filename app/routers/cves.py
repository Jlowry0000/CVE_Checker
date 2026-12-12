"""CVE read endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..auth import Principal, require_viewer
from ..db import get_db
from ..models import Cve
from ..schemas import CveDetail, CveSummary

router = APIRouter(prefix="/api/cves", tags=["cves"])


@router.get("", response_model=list[CveSummary])
def list_cves(
    q: str | None = Query(default=None, max_length=200),
    severity: str | None = Query(default=None, max_length=16),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=2_147_483_647),
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> list[Cve]:
    """List CVEs with optional text search and severity filter."""
    stmt = select(Cve)
    if severity:
        stmt = stmt.where(Cve.severity == severity.lower())
    if q:
        pattern = f"%{q}%"
        stmt = stmt.where(or_(Cve.cve_id.ilike(pattern), Cve.title.ilike(pattern)))
    stmt = stmt.order_by(Cve.id.desc()).limit(limit).offset(offset)
    return list(db.scalars(stmt).all())


@router.get("/{cve_id}", response_model=CveDetail)
def get_cve(
    cve_id: str,
    db: Session = Depends(get_db),
    _: Principal = Depends(require_viewer),
) -> CveDetail:
    """Return a single CVE with full detail."""
    cve = db.scalar(select(Cve).where(Cve.cve_id == cve_id.upper()))
    if cve is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="CVE not found."
        )
    return CveDetail(
        cve_id=cve.cve_id,
        title=cve.title,
        severity=cve.severity,
        cvss_score=cve.cvss_score,
        cwe=cve.cwe,
        affected_products=list(cve.affected_products or []),
        published_at=cve.published_at,
        source_url=cve.source_url,
        description=cve.description,
        remediation=cve.remediation,
        llm_summary=cve.llm_summary,
        threat_nid=cve.threat.nid if cve.threat else None,
        threat_title=cve.threat.title if cve.threat else None,
    )
