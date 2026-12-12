"""Pydantic schemas used for API request/response validation.

These models define the public JSON contract of the API. ``from_attributes=True``
lets a schema be built directly from a SQLAlchemy ORM object, so responses can
serialise ORM rows without manual field copying (except where a nested/derived
value is needed).
"""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class CveSummary(BaseModel):
    """Compact CVE representation used in list endpoints and nested in findings."""

    model_config = ConfigDict(from_attributes=True)

    cve_id: str
    title: str | None = None
    severity: str | None = None
    cvss_score: float | None = None
    cwe: str | None = None
    affected_products: list[str] = Field(default_factory=list)
    published_at: str | None = None
    source_url: str | None = None


class CveDetail(CveSummary):
    """Full CVE representation, including narrative and remediation text."""

    description: str | None = None
    remediation: str | None = None
    llm_summary: str | None = None
    threat_nid: int | None = None
    threat_title: str | None = None


class RefreshRunOut(BaseModel):
    """The outcome of a single ingestion run (scheduled or manual)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    trigger: str
    status: str
    triggered_by: str | None = None
    started_at: dt.datetime
    finished_at: dt.datetime | None = None
    total_fetched: int = 0
    new_count: int = 0
    updated_count: int = 0
    unchanged_count: int = 0
    skipped_count: int = 0
    matched_count: int = 0
    error: str | None = None


class InventoryListOut(BaseModel):
    """An uploaded/imported software inventory ("MS list")."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    source_filename: str | None = None
    uploaded_by: str | None = None
    uploaded_at: dt.datetime
    row_count: int
    is_active: bool


class InventoryItemOut(BaseModel):
    """A single row of an inventory."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    row_number: int | None = None
    product: str
    version: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    asset_id: str | None = None
    notes: str | None = None


class InventoryFromUrl(BaseModel):
    """Request body for importing an inventory from a URL."""

    name: str = Field(min_length=1, max_length=200)
    url: str = Field(min_length=1, max_length=2000)
    description: str | None = Field(default=None, max_length=2000)
    deactivate_others: bool = True


class FindingOut(BaseModel):
    """A potential match between a CVE and an inventory item."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    match_type: str
    confidence: float
    needs_review: bool
    details: dict
    cve: CveSummary
    inventory_item: InventoryItemOut


class WhoAmI(BaseModel):
    """The authenticated caller and their effective roles."""

    name: str
    roles: list[str]
    is_admin: bool
    is_viewer: bool


class MessageResponse(BaseModel):
    """A simple human-readable status message."""

    message: str
