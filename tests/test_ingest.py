"""Tests for the ingestion service."""

from __future__ import annotations

import httpx
import pytest

from app.models import Cve, Finding, InventoryItem, InventoryList, RefreshRun
from app.services import ingest


def _client(records: list[dict], status_code: int = 200) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status_code, json={"ERROR": False, "response": records})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_validate_upstream_url() -> None:
    allowlist = ("www.cyber.gc.ca",)
    ingest.validate_upstream_url("https://www.cyber.gc.ca/api/x", allowlist)
    with pytest.raises(ingest.IngestError):
        ingest.validate_upstream_url("http://www.cyber.gc.ca/api/x", allowlist)
    with pytest.raises(ingest.IngestError):
        ingest.validate_upstream_url("https://evil.example.com/x", allowlist)


def test_fetch_threats_ok(settings, sample_records) -> None:
    client = _client(sample_records)
    records = ingest.fetch_threats(client=client, settings=settings)
    assert len(records) == 3


def test_fetch_threats_error_payload(settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ERROR": True, "response": "bad"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ingest.IngestError):
        ingest.fetch_threats(client=client, settings=settings)


def test_fetch_threats_http_error(settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ingest.IngestError):
        ingest.fetch_threats(client=client, settings=settings)


def test_upsert_counts_new_and_skips_archived(session, sample_records) -> None:
    counts = ingest.upsert_threats(session, sample_records)
    session.commit()
    assert counts["new"] == 2  # nid 9001, 9002 (9003 is archived)
    assert counts["skipped"] == 1
    assert counts["new_cves"] == 1  # only nid 9001 carries a CVE
    assert session.query(Cve).count() == 1


def test_upsert_second_pass_is_unchanged(session, sample_records) -> None:
    ingest.upsert_threats(session, sample_records)
    session.commit()
    counts = ingest.upsert_threats(session, sample_records)
    assert counts["new"] == 0
    assert counts["unchanged"] == 2


def test_upsert_detects_update(session, sample_records) -> None:
    ingest.upsert_threats(session, sample_records)
    session.commit()

    modified = [dict(record) for record in sample_records]
    modified[0] = dict(modified[0])
    modified[0]["date_modified_ts"] = "2027-01-01T00:00:00Z"
    modified[0]["body"] = ["<p>Updated advisory content.</p>"]

    counts = ingest.upsert_threats(session, modified)
    session.commit()
    assert counts["updated"] == 1


def test_upsert_skips_invalid_records(session) -> None:
    counts = ingest.upsert_threats(session, ["not a dict", {"no": "nid"}])  # type: ignore[list-item]
    assert counts["skipped"] == 2


def test_run_ingest_success(session, settings, sample_records) -> None:
    client = _client(sample_records)
    run = ingest.run_ingest(
        session, trigger="manual", actor="tester", client=client, settings=settings
    )
    assert run.status == "success"
    assert run.new_count == 2
    assert run.total_fetched == 3
    assert run.finished_at is not None


def test_run_ingest_failure_is_recorded(session, settings) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    with pytest.raises(ingest.IngestError):
        ingest.run_ingest(session, trigger="scheduled", client=client, settings=settings)

    run = session.query(RefreshRun).order_by(RefreshRun.id.desc()).first()
    assert run is not None
    assert run.status == "failed"
    assert run.error
    # A failed run must still be stamped as finished (not left "running").
    assert run.finished_at is not None


def test_run_ingest_auto_matches_new_cve(session, settings, sample_records) -> None:
    """A new CVE triggers matching against the active inventory automatically."""
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(
        InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework", version="4.8")
    )
    session.commit()

    client = _client(sample_records)
    run = ingest.run_ingest(session, trigger="manual", client=client, settings=settings)

    assert run.status == "success"
    assert run.matched_count == 1
    assert session.query(Finding).count() == 1


def test_run_ingest_skips_matching_when_disabled(session, settings, sample_records) -> None:
    inventory = InventoryList(name="inv", is_active=True)
    session.add(inventory)
    session.flush()
    session.add(InventoryItem(list_id=inventory.id, product="Microsoft .NET Framework"))
    session.commit()

    client = _client(sample_records)
    run = ingest.run_ingest(
        session, trigger="manual", client=client, settings=settings, auto_match=False
    )
    assert run.matched_count == 0
    assert session.query(Finding).count() == 0
