"""Tests for inventory upload and management."""

from __future__ import annotations

from fastapi.testclient import TestClient

import app.routers.inventory as inventory_router
from app.models import Cve, Finding
from app.security import OutboundUrlError

CSV = (
    b"product,version,vendor,hostname\n"
    b"Apache HTTP Server,2.4.1,Apache,web01\n"
    b"Microsoft .NET Framework,4.8,Microsoft,app01\n"
)


def test_upload_and_list(client: TestClient, admin_headers: dict) -> None:
    files = {"file": ("inv.csv", CSV, "text/csv")}
    response = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "Q4 inventory", "deactivate_others": "true"},
        headers=admin_headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["row_count"] == 2
    assert body["is_active"] is True

    listing = client.get("/api/inventory/lists", headers=admin_headers)
    assert listing.status_code == 200
    assert len(listing.json()) == 1

    items = client.get(
        f"/api/inventory/lists/{body['id']}/items", headers=admin_headers
    )
    assert items.status_code == 200
    assert len(items.json()) == 2


def test_upload_deactivates_previous(client: TestClient, admin_headers: dict) -> None:
    files = {"file": ("inv.csv", CSV, "text/csv")}
    first = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "first", "deactivate_others": "true"},
        headers=admin_headers,
    ).json()
    second = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "second", "deactivate_others": "true"},
        headers=admin_headers,
    ).json()
    assert second["is_active"] is True

    listing = client.get("/api/inventory/lists", headers=admin_headers).json()
    by_id = {item["id"]: item for item in listing}
    assert by_id[first["id"]]["is_active"] is False


def test_upload_forbidden_for_viewer(client: TestClient, viewer_headers: dict) -> None:
    files = {"file": ("inv.csv", CSV, "text/csv")}
    response = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "x"},
        headers=viewer_headers,
    )
    assert response.status_code == 403


def test_upload_invalid_csv(client: TestClient, admin_headers: dict) -> None:
    files = {"file": ("bad.csv", b"foo,bar\n1,2\n", "text/csv")}
    response = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "x"},
        headers=admin_headers,
    )
    assert response.status_code == 400


def test_upload_oversized_field(client: TestClient, admin_headers: dict) -> None:
    """A field over the column limit is a clean 400, not a 500."""
    csv = ("product,version\n" + "x" * 300 + ",1.0\n").encode()
    files = {"file": ("inv.csv", csv, "text/csv")}
    response = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "x"},
        headers=admin_headers,
    )
    assert response.status_code == 400


def test_huge_list_id_rejected(client: TestClient, admin_headers: dict) -> None:
    response = client.get(
        "/api/inventory/lists/99999999999/items", headers=admin_headers
    )
    assert response.status_code == 422


def test_delete_list(client: TestClient, admin_headers: dict) -> None:
    files = {"file": ("inv.csv", CSV, "text/csv")}
    created = client.post(
        "/api/inventory/lists",
        files=files,
        data={"name": "x"},
        headers=admin_headers,
    ).json()
    response = client.delete(
        f"/api/inventory/lists/{created['id']}", headers=admin_headers
    )
    assert response.status_code == 204
    listing = client.get("/api/inventory/lists", headers=admin_headers).json()
    assert listing == []


# --- Import from URL -------------------------------------------------------


def test_import_from_url(client: TestClient, admin_headers: dict, monkeypatch) -> None:
    monkeypatch.setattr(
        inventory_router, "fetch_inventory_bytes", lambda url, settings=None: CSV
    )
    response = client.post(
        "/api/inventory/lists/from-url",
        json={"name": "from url", "url": "https://example.com/inv.csv"},
        headers=admin_headers,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["row_count"] == 2
    assert body["is_active"] is True


def test_import_from_url_blocked_ssrf(client: TestClient, admin_headers: dict, monkeypatch) -> None:
    def boom(url, settings=None):  # noqa: ANN001
        raise OutboundUrlError("URL resolves to a non-public address, which is not allowed.")

    monkeypatch.setattr(inventory_router, "fetch_inventory_bytes", boom)
    response = client.post(
        "/api/inventory/lists/from-url",
        json={"name": "x", "url": "https://10.0.0.1/inv.csv"},
        headers=admin_headers,
    )
    assert response.status_code == 400


def test_import_from_url_requires_admin(client: TestClient, viewer_headers: dict) -> None:
    response = client.post(
        "/api/inventory/lists/from-url",
        json={"name": "x", "url": "https://example.com/inv.csv"},
        headers=viewer_headers,
    )
    assert response.status_code == 403


def test_import_from_url_runs_matching(
    client: TestClient, admin_headers: dict, session, monkeypatch
) -> None:
    session.add(Cve(cve_id="CVE-2026-142748", affected_products=["Microsoft .NET Framework"]))
    session.commit()
    monkeypatch.setattr(
        inventory_router, "fetch_inventory_bytes", lambda url, settings=None: CSV
    )
    response = client.post(
        "/api/inventory/lists/from-url",
        json={"name": "inv", "url": "https://example.com/inv.csv"},
        headers=admin_headers,
    )
    assert response.status_code == 201
    # Matching ran automatically on import.
    assert session.query(Finding).count() == 1
