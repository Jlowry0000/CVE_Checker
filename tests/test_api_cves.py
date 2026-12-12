"""Tests for the CVE read API."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import Cve


def _seed(session) -> None:
    session.add(
        Cve(
            cve_id="CVE-2026-142748",
            title="Critical vulnerability impacting Microsoft .NET Framework",
            severity="critical",
            affected_products=["Microsoft .NET Framework"],
        )
    )
    session.add(Cve(cve_id="CVE-2020-0001", title="Old issue", severity="low"))
    session.commit()


def test_list_cves(client: TestClient, session) -> None:
    _seed(session)
    response = client.get("/api/cves")
    assert response.status_code == 200
    ids = {item["cve_id"] for item in response.json()}
    assert ids == {"CVE-2026-142748", "CVE-2020-0001"}


def test_get_cve_detail(client: TestClient, session) -> None:
    _seed(session)
    response = client.get("/api/cves/CVE-2026-142748")
    assert response.status_code == 200
    body = response.json()
    assert body["severity"] == "critical"
    assert body["affected_products"] == ["Microsoft .NET Framework"]


def test_get_cve_not_found(client: TestClient) -> None:
    assert client.get("/api/cves/CVE-1999-0001").status_code == 404


def test_search_by_query(client: TestClient, session) -> None:
    _seed(session)
    response = client.get("/api/cves", params={"q": "142748"})
    assert response.status_code == 200
    assert len(response.json()) == 1


def test_filter_by_severity(client: TestClient, session) -> None:
    _seed(session)
    response = client.get("/api/cves", params={"severity": "low"})
    assert len(response.json()) == 1
    assert response.json()[0]["cve_id"] == "CVE-2020-0001"


def test_huge_offset_rejected(client: TestClient) -> None:
    """An offset beyond 32-bit range must be a 422, not an OverflowError/500."""
    response = client.get("/api/cves", params={"offset": 9_999_999_999})
    assert response.status_code == 422
