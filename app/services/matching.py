"""Matching engine.

Compares each CVE's affected products against the uploaded software inventory
and records :class:`~app.models.Finding` rows.

Matching is name-based and conservative:

* ``exact``  - normalised product names are identical.
* ``fuzzy``  - similarity above the configured threshold (or one name contains
  the other). These are flagged ``needs_review`` because version ranges from the
  advisory cannot always be determined automatically.
"""

from __future__ import annotations

import re
from difflib import SequenceMatcher

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import Cve, Finding, InventoryItem, InventoryList

_NORMALISE_RE = re.compile(r"[^a-z0-9]+")

#: Tokens that add noise when comparing product names.
_NOISE_TOKENS = {
    "the", "a", "an", "inc", "corp", "corporation", "ltd", "llc", "co",
    "software", "application", "applications", "app", "suite", "edition",
    "server", "client", "for", "and", "of",
}


def normalize_name(value: str | None) -> str:
    """Normalise a product name for comparison.

    Lower-cases, replaces punctuation with spaces, and drops generic noise
    tokens (e.g. "server", "the") so that minor naming differences do not matter.
    """
    if not value:
        return ""
    tokens = _NORMALISE_RE.sub(" ", value.lower()).split()
    tokens = [token for token in tokens if token not in _NOISE_TOKENS]
    return " ".join(tokens)


def similarity(left: str, right: str) -> float:
    """Similarity ratio between two normalised strings (0.0 - 1.0)."""
    if not left or not right:
        return 0.0
    if left == right:
        return 1.0
    ratio = SequenceMatcher(None, left, right).ratio()
    # If one name contains the other (e.g. "apache" in "apache http"), treat it
    # as a strong match even though the raw ratio may be low.
    if left in right or right in left:
        ratio = max(ratio, 0.9)
    return ratio


# TODO(planned: version-range matching)
def version_tokens(value: str | None) -> tuple[int, ...]:
    """Extract a comparable tuple of integers from a version string.

    e.g. "2.4.1" -> (2, 4, 1). Non-numeric text is ignored.
    """
    if not value:
        return ()
    return tuple(int(part) for part in re.findall(r"\d+", value))


def _best_match_normalised(
    norm_item: str,
    products: list[str],
    norm_products: list[str],
    threshold: float,
) -> tuple[str, float, str] | None:
    """Match pre-normalised names, returning ``(match_type, confidence, product)``.

    ``norm_products`` must be the normalised form of ``products`` (same order).
    Keeping normalisation outside the loop lets callers compute it once per
    item/CVE rather than once per candidate pair.
    """
    if not norm_item:
        return None

    best: tuple[str, float, str] | None = None
    for candidate, norm_candidate in zip(products, norm_products, strict=True):
        if not norm_candidate:
            continue
        if norm_item == norm_candidate:
            return ("exact", 1.0, candidate)
        score = similarity(norm_item, norm_candidate)
        if score >= threshold and (best is None or score > best[1]):
            best = ("fuzzy", score, candidate)
    return best


def best_match(
    item_product: str,
    affected_products: list[str],
    threshold: float,
) -> tuple[str, float, str] | None:
    """Return ``(match_type, confidence, matched_product)`` or ``None``.

    An exact normalised match short-circuits; otherwise the highest-scoring
    fuzzy candidate at or above ``threshold`` is returned.
    """
    products = list(affected_products or [])
    norm_products = [normalize_name(candidate) for candidate in products]
    return _best_match_normalised(
        normalize_name(item_product), products, norm_products, threshold
    )


def _target_items_query(db: Session, list_id: int | None) -> list[InventoryItem]:
    """Return the inventory items to match against.

    When ``list_id`` is given, only that list is used; otherwise every item in
    the currently active list(s) is returned.
    """
    stmt = select(InventoryItem)
    if list_id is not None:
        stmt = stmt.where(InventoryItem.list_id == list_id)
    else:
        stmt = stmt.join(InventoryList).where(InventoryList.is_active.is_(True))
    return db.scalars(stmt).all()


def run_matching(db: Session, *, list_id: int | None = None) -> dict[str, int]:
    """Match all CVEs against the (active) inventory and persist findings.

    Complexity: product names are normalised once per item and once per CVE
    (O(items + cves x products_per_cve)), and every existing finding is loaded
    in a single query into a ``(cve_id, inventory_item_id)`` lookup. The
    comparison is O(items x cves x products_per_cve); the only database write
    is one batched flush, so repeated runs stay idempotent without a per-pair
    SELECT.
    """
    settings = get_settings()
    threshold = settings.fuzzy_match_threshold

    cves = db.scalars(select(Cve)).all()
    items = _target_items_query(db, list_id)

    # Precompute normalised names once, not once per (item, CVE) pair.
    normalised_items = [(item, normalize_name(item.product)) for item in items]
    normalised_cves = [
        (
            cve,
            list(cve.affected_products or []),
            [normalize_name(product) for product in (cve.affected_products or [])],
        )
        for cve in cves
    ]

    # Preload existing findings so the loop never issues a per-pair SELECT.
    existing_by_key = {
        (finding.cve_id, finding.inventory_item_id): finding
        for finding in db.scalars(select(Finding)).all()
    }

    created = 0
    updated = 0
    new_findings: list[Finding] = []
    for item, norm_item in normalised_items:
        if not norm_item:
            continue
        for cve, products, norm_products in normalised_cves:
            result = _best_match_normalised(
                norm_item, products, norm_products, threshold
            )
            if result is None:
                continue
            match_type, confidence, matched = result
            # Only exact name matches are auto-accepted; everything else is
            # flagged so a human can confirm (version ranges are not parsed).
            needs_review = match_type != "exact"
            details = {
                "matched_product": matched,
                "ratio": round(confidence, 4),
                "affected_products": products,
                "version_verified": False,
            }
            existing = existing_by_key.get((cve.id, item.id))
            if existing is None:
                new_findings.append(
                    Finding(
                        cve_id=cve.id,
                        inventory_item_id=item.id,
                        list_id=item.list_id,
                        match_type=match_type,
                        confidence=confidence,
                        needs_review=needs_review,
                        details=details,
                    )
                )
                created += 1
            else:
                # Refresh the existing finding in place.
                existing.match_type = match_type
                existing.confidence = confidence
                existing.needs_review = needs_review
                existing.details = details
                updated += 1

    if new_findings:
        db.add_all(new_findings)
    db.commit()
    return {"created": created, "updated": updated, "items": len(items), "cves": len(cves)}
