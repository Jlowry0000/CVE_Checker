"""Audit logging helper for security-relevant actions."""

from __future__ import annotations

from sqlalchemy.orm import Session

from .models import AuditLog


def record(
    db: Session,
    *,
    actor: str | None,
    action: str,
    target: str | None = None,
    detail: dict | None = None,
    client_ip: str | None = None,
) -> AuditLog:
    """Persist an audit log entry."""
    entry = AuditLog(
        actor=actor,
        action=action,
        target=target,
        detail=detail or {},
        client_ip=client_ip,
    )
    db.add(entry)
    db.commit()
    return entry
