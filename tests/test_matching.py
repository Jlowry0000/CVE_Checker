"""Tests for the matching engine."""

from __future__ import annotations

from app.models import Cve, Finding, InventoryItem, InventoryList
from app.services import matching


def test_normalize_name() -> None:
    assert matching.normalize_name("Apache HTTP Server") == "apache http"
    assert matching.normalize_name("The Microsoft Corporation") == "microsoft"
    assert matching.normalize_name(None) == ""


def test_similarity() -> None:
    assert matching.similarity("apache http", "apache http") == 1.0
    assert matching.similarity("apache", "apache http") >= 0.9
    assert matching.similarity("", "x") == 0.0


def test_version_tokens() -> None:
    assert matching.version_tokens("2.4.1") == (2, 4, 1)
    assert matching.version_tokens("v10") == (10,)
    assert matching.version_tokens(None) == ()


def test_best_match_exact() -> None:
    result = matching.best_match(
        "Microsoft .NET Framework", ["Microsoft .NET Framework"], 0.86
    )
    assert result is not None
    assert result[0] == "exact"
    assert result[1] == 1.0


def test_best_match_fuzzy() -> None:
    result = matching.best_match(
        "Microsoft .NET Framework 4.8", ["Microsoft .NET Framework"], 0.8
    )
    assert result is not None
    assert result[0] == "fuzzy"
    assert result[1] >= 0.8


def test_best_match_none_below_threshold() -> None:
    assert matching.best_match("Notepad", ["Apache HTTP Server"], 0.95) is None


def test_run_matching_creates_findings(session) -> None:
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(
        InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework", version="4.8")
    )
    session.add(InventoryItem(list_id=inventory.id, product="Notepad"))
    session.add(
        Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"])
    )
    session.commit()

    result = matching.run_matching(session)

    assert result["created"] == 1
    assert result["items"] == 2
    assert result["cves"] == 1


def test_run_matching_is_idempotent(session) -> None:
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework"))
    session.add(Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"]))
    session.commit()

    first = matching.run_matching(session)
    second = matching.run_matching(session)
    assert first["created"] == 1
    assert second["created"] == 0
    assert second["updated"] == 1


def test_run_matching_respects_active_flag(session) -> None:
    inactive = InventoryList(name="old", is_active=False)
    session.add(inactive)
    session.flush()
    session.add(InventoryItem(list_id=inactive.id, product="Microsoft .NET Framework"))
    session.add(Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"]))
    session.commit()

    result = matching.run_matching(session)
    assert result["items"] == 0
    assert result["created"] == 0


def test_run_matching_multiple_pairs_and_no_duplicates(session) -> None:
    """Multiple item/CVE pairs create exactly one finding each and stay idempotent."""
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(InventoryItem(list_id=inventory.id, product="Apache HTTP Server"))
    session.add(InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework"))
    session.add(InventoryItem(list_id=inventory.id, product="Notepad"))
    session.add(Cve(cve_id="CVE-2026-0001", affected_products=["Apache HTTP Server"]))
    session.add(Cve(cve_id="CVE-2026-0002", affected_products=["Microsoft .NET Framework"]))
    session.commit()

    first = matching.run_matching(session)
    assert first["created"] == 2
    assert first["items"] == 3
    assert first["cves"] == 2
    assert session.query(Finding).count() == 2

    # A second run updates the same rows rather than inserting duplicates.
    second = matching.run_matching(session)
    assert second["created"] == 0
    assert second["updated"] == 2
    assert session.query(Finding).count() == 2


def test_run_matching_ignores_empty_item_product(session) -> None:
    """Items whose product normalises to nothing are skipped safely."""
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(InventoryItem(list_id=inventory.id, product="the software"))
    session.add(Cve(cve_id="CVE-2026-0003", affected_products=["the software"]))
    session.commit()

    result = matching.run_matching(session)
    assert result["created"] == 0
    assert session.query(Finding).count() == 0
