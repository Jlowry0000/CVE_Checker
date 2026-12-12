"""Tests for the findings API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import Cve, InventoryItem, InventoryList


def _seed(session) -> None:
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(
        InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework", version="4.8")
    )
    session.add(
        Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"])
    )
    session.commit()


def test_run_matching_and_list(client: TestClient, admin_headers: dict, session) -> None:
    _seed(session)
    run = client.post("/api/findings/run", headers=admin_headers)
    assert run.status_code == 200
    assert "Matched" in run.json()["message"]

    findings = client.get("/api/findings", headers=admin_headers)
    assert findings.status_code == 200
    body = findings.json()
    assert len(body) == 1
    assert body[0]["cve"]["cve_id"] == "CVE-2026-142748"
    assert body[0]["match_type"] == "exact"
    assert body[0]["needs_review"] is False


def test_run_matching_requires_admin(client: TestClient, viewer_headers: dict) -> None:
    response = client.post("/api/findings/run", headers=viewer_headers)
    assert response.status_code == 403


def test_filter_needs_review(client: TestClient, admin_headers: dict, session) -> None:
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    # Fuzzy-ish product name so it is flagged for review.
    session.add(InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework 4.8"))
    session.add(Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"]))
    session.commit()

    client.post("/api/findings/run", headers=admin_headers)
    response = client.get(
        "/api/findings", params={"needs_review": "true"}, headers=admin_headers
    )
    assert response.status_code == 200
    assert len(response.json()) == 1


def test_huge_offset_rejected(client: TestClient, admin_headers: dict) -> None:
    response = client.get(
        "/api/findings", params={"offset": 9_999_999_999}, headers=admin_headers
    )
    assert response.status_code == 422


def test_huge_list_id_rejected(client: TestClient, admin_headers: dict) -> None:
    response = client.get(
        "/api/findings", params={"list_id": 9_999_999_999}, headers=admin_headers
    )
    assert response.status_code == 422
