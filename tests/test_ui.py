"""Tests for the server-rendered UI."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.models import Cve


def test_dashboard_renders(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "Dashboard" in response.text


def test_admin_page_for_admin(client: TestClient, admin_headers: dict) -> None:
    response = client.get("/admin", headers=admin_headers)
    assert response.status_code == 200
    assert "Upload software inventory" in response.text


def test_admin_page_forbidden_for_viewer(client: TestClient, viewer_headers: dict) -> None:
    response = client.get("/admin", headers=viewer_headers)
    assert response.status_code == 403


def test_cve_detail_page(client: TestClient, session) -> None:
    session.add(Cve(cve_id="CVE-2026-142748", title="Test CVE", severity="critical"))
    session.commit()
    response = client.get("/cves/CVE-2026-142748")
    assert response.status_code == 200
    assert "CVE-2026-142748" in response.text


def test_findings_page_renders(client: TestClient) -> None:
    response = client.get("/findings")
    assert response.status_code == 200
    assert "Findings" in response.text


# --- Viewer role required on read pages ------------------------------------


def test_dashboard_requires_viewer(
    client: TestClient, principal_header
) -> None:
    response = client.get("/", headers=principal_header(roles=()))
    assert response.status_code == 403


def test_findings_page_requires_viewer(
    client: TestClient, principal_header
) -> None:
    response = client.get("/findings", headers=principal_header(roles=()))
    assert response.status_code == 403


def test_cve_detail_requires_viewer(
    client: TestClient, principal_header
) -> None:
    response = client.get("/cves/CVE-2026-142748", headers=principal_header(roles=()))
    assert response.status_code == 403


# --- Friendly HTML error pages ---------------------------------------------


def test_unknown_cve_renders_html_error(client: TestClient) -> None:
    response = client.get("/cves/CVE-1999-9999")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert "CVE not found." in response.text


def test_unknown_page_renders_html_404(client: TestClient) -> None:
    response = client.get("/no-such-page")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith("text/html")
    assert "Page not found." in response.text
