"""SQLAlchemy ORM models.

Schema overview
---------------
``Threat``          one Cyber Centre alert/advisory (dedupe key: ``nid``)
``Cve``             a CVE extracted from a threat (unique ``cve_id``)
``InventoryList``   an uploaded "MS list" (software inventory)
``InventoryItem``   a single row of an inventory list
``Finding``         a match between a CVE and an inventory item
``RefreshRun``      an ingestion run (scheduled or manual)
``AuditLog``        security-relevant actions performed by users
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> dt.datetime:
    """Timezone-aware UTC timestamp."""
    return dt.datetime.now(dt.UTC)


class Threat(Base):
    """A published alert or advisory from the Canadian Centre for Cyber Security."""

    __tablename__ = "threat"

    id: Mapped[int] = mapped_column(primary_key=True)
    nid: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    uuid: Mapped[str | None] = mapped_column(String(64), index=True)
    serial_number: Mapped[str | None] = mapped_column(String(32), index=True)
    alert_type: Mapped[int | None] = mapped_column(Integer)
    title: Mapped[str] = mapped_column(Text)
    url: Mapped[str | None] = mapped_column(Text)
    subject: Mapped[str | None] = mapped_column(String(128), index=True)
    lang: Mapped[str] = mapped_column(String(8), default="en")
    moderation_state: Mapped[str | None] = mapped_column(String(32), index=True)
    date_created: Mapped[str | None] = mapped_column(String(64))
    date_modified_ts: Mapped[str | None] = mapped_column(String(64), index=True)
    summary: Mapped[str | None] = mapped_column(Text)
    raw_body: Mapped[str | None] = mapped_column(Text)
    # Hash of the fields that indicate a meaningful change (title, body, date).
    content_hash: Mapped[str | None] = mapped_column(String(64), index=True)
    # True only until the advisory is next seen with different content.
    is_new: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    first_seen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    last_seen_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    cves: Mapped[list[Cve]] = relationship(
        back_populates="threat", cascade="all, delete-orphan"
    )


class Cve(Base):
    """A CVE extracted from a :class:`Threat`."""

    __tablename__ = "cve"

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    threat_id: Mapped[int | None] = mapped_column(
        ForeignKey("threat.id", ondelete="CASCADE"), index=True
    )
    title: Mapped[str | None] = mapped_column(Text)
    description: Mapped[str | None] = mapped_column(Text)
    cwe: Mapped[str | None] = mapped_column(String(32))
    severity: Mapped[str | None] = mapped_column(String(16), index=True)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    affected_products: Mapped[list[str]] = mapped_column(JSON, default=list)
    remediation: Mapped[str | None] = mapped_column(Text)
    llm_summary: Mapped[str | None] = mapped_column(Text)
    source_url: Mapped[str | None] = mapped_column(Text)
    published_at: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow
    )

    threat: Mapped[Threat | None] = relationship(back_populates="cves")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="cve", cascade="all, delete-orphan"
    )


class InventoryList(Base):
    """An uploaded software inventory ("MS list")."""

    __tablename__ = "inventory_list"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), index=True)
    description: Mapped[str | None] = mapped_column(Text)
    source_filename: Mapped[str | None] = mapped_column(String(255))
    content_sha256: Mapped[str | None] = mapped_column(String(64))
    uploaded_by: Mapped[str | None] = mapped_column(String(255))
    uploaded_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    row_count: Mapped[int] = mapped_column(Integer, default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)

    items: Mapped[list[InventoryItem]] = relationship(
        back_populates="inventory_list", cascade="all, delete-orphan"
    )


class InventoryItem(Base):
    """A single software entry within an :class:`InventoryList`."""

    __tablename__ = "inventory_item"

    id: Mapped[int] = mapped_column(primary_key=True)
    list_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_list.id", ondelete="CASCADE"), index=True
    )
    row_number: Mapped[int | None] = mapped_column(Integer)
    product: Mapped[str] = mapped_column(String(255), index=True)
    version: Mapped[str | None] = mapped_column(String(128))
    vendor: Mapped[str | None] = mapped_column(String(128), index=True)
    hostname: Mapped[str | None] = mapped_column(String(255))
    asset_id: Mapped[str | None] = mapped_column(String(128))
    notes: Mapped[str | None] = mapped_column(Text)
    raw: Mapped[dict] = mapped_column(JSON, default=dict)

    inventory_list: Mapped[InventoryList] = relationship(back_populates="items")
    findings: Mapped[list[Finding]] = relationship(
        back_populates="inventory_item", cascade="all, delete-orphan"
    )


class Finding(Base):
    """A potential match between a :class:`Cve` and an :class:`InventoryItem`."""

    __tablename__ = "finding"
    __table_args__ = (
        UniqueConstraint("cve_id", "inventory_item_id", name="uq_finding_cve_item"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[int] = mapped_column(
        ForeignKey("cve.id", ondelete="CASCADE"), index=True
    )
    inventory_item_id: Mapped[int] = mapped_column(
        ForeignKey("inventory_item.id", ondelete="CASCADE"), index=True
    )
    list_id: Mapped[int | None] = mapped_column(
        ForeignKey("inventory_list.id", ondelete="CASCADE"), index=True
    )
    match_type: Mapped[str] = mapped_column(String(16), index=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    # Fuzzy (non-exact) matches require human confirmation.
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )

    cve: Mapped[Cve] = relationship(back_populates="findings")
    inventory_item: Mapped[InventoryItem] = relationship(back_populates="findings")


class RefreshRun(Base):
    """A record of one ingestion execution."""

    __tablename__ = "refresh_run"

    id: Mapped[int] = mapped_column(primary_key=True)
    trigger: Mapped[str] = mapped_column(String(16), index=True)  # manual | scheduled
    status: Mapped[str] = mapped_column(String(16), index=True)  # running|success|failed
    triggered_by: Mapped[str | None] = mapped_column(String(255))
    started_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow
    )
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    total_fetched: Mapped[int] = mapped_column(Integer, default=0)
    new_count: Mapped[int] = mapped_column(Integer, default=0)
    updated_count: Mapped[int] = mapped_column(Integer, default=0)
    unchanged_count: Mapped[int] = mapped_column(Integer, default=0)
    skipped_count: Mapped[int] = mapped_column(Integer, default=0)
    # Findings created by automatic matching during this run.
    matched_count: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)


class AuditLog(Base):
    """Security-relevant action performed by a user or the scheduler."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str | None] = mapped_column(String(255), index=True)
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str | None] = mapped_column(String(255))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    client_ip: Mapped[str | None] = mapped_column(String(64))
