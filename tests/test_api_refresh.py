"""Tests for the manual refresh endpoint."""

from __future__ import annotations

from fastapi.testclient import TestClient

import app.services.ingest as ingest


def test_manual_refresh(
    client: TestClient, admin_headers: dict, sample_records, monkeypatch
) -> None:
    monkeypatch.setattr(ingest, "fetch_threats", lambda **kwargs: sample_records)
    response = client.post("/api/refresh", headers=admin_headers)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "success"
    assert body["new_count"] == 2
    assert body["trigger"] == "manual"
    assert body["matched_count"] == 0  # no inventory configured


def test_refresh_history(
    client: TestClient, admin_headers: dict, sample_records, monkeypatch
) -> None:
    monkeypatch.setattr(ingest, "fetch_threats", lambda **kwargs: sample_records)
    client.post("/api/refresh", headers=admin_headers)
    response = client.get("/api/refresh/runs", headers=admin_headers)
    assert response.status_code == 200
    assert len(response.json()) >= 1


def test_manual_refresh_requires_admin(client: TestClient, viewer_headers: dict) -> None:
    response = client.post("/api/refresh", headers=viewer_headers)
    assert response.status_code == 403


def test_manual_refresh_upstream_failure(
    client: TestClient, admin_headers: dict, monkeypatch
) -> None:
    def boom(**kwargs):
        raise ingest.IngestError("upstream down")

    monkeypatch.setattr(ingest, "fetch_threats", boom)
    response = client.post("/api/refresh", headers=admin_headers)
    assert response.status_code == 502
