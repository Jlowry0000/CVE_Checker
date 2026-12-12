"""Tests for advisory enrichment."""

from __future__ import annotations

from app.models import Threat
from app.services import enrich


def _threat(**kwargs) -> Threat:
    base = {
        "nid": 1,
        "title": "",
        "raw_body": "",
        "subject": None,
        "url": "/x",
        "date_modified_ts": "2026-01-01T00:00:00Z",
    }
    base.update(kwargs)
    return Threat(**base)


def test_extract_cve_ids_sorted_and_deduped() -> None:
    ids = enrich.extract_cve_ids("CVE-2026-1234 and cve-2020-0001 and CVE-2026-1234")
    assert ids == ["CVE-2020-0001", "CVE-2026-1234"]


def test_extract_cwe() -> None:
    assert enrich.extract_cwe("classified as CWE-94") == "CWE-94"
    assert enrich.extract_cwe("no cwe here") is None


def test_extract_cvss() -> None:
    assert enrich.extract_cvss("CVSS base score 9.8") == 9.8
    assert enrich.extract_cvss("no score") is None


def test_extract_severity() -> None:
    assert enrich.extract_severity("a critical vulnerability") == "critical"
    assert enrich.extract_severity("moderate issue") == "medium"
    assert enrich.extract_severity("nothing relevant") is None


def test_extract_affected_products() -> None:
    products = enrich.extract_affected_products(
        "Critical vulnerability impacting Microsoft .NET Framework and ASP.NET - CVE-2026-1",
        "microsoft",
        "a vulnerability affecting Microsoft .NET Framework and ASP.NET applications",
    )
    joined = " ".join(products).lower()
    assert "microsoft" in joined
    assert ".net framework" in joined


def test_extract_affected_products_filters_noise() -> None:
    products = enrich.extract_affected_products(
        "Advisory",
        "other",
        "This affects the following products: SolarWinds Orion Platform.",
    )
    lowered = [p.lower() for p in products]
    assert "other" not in lowered
    assert "the following" not in lowered
    assert all("following" not in p for p in lowered)


def test_extract_remediation() -> None:
    text = (
        "This issue is severe. Microsoft has released security updates. "
        "Organizations should update affected systems immediately."
    )
    remediation = enrich.extract_remediation(text)
    assert remediation is not None
    assert "update" in remediation.lower()


def test_enrich_threat_creates_cve(session) -> None:
    threat = _threat(
        nid=10,
        title=(
            "AL26-030 - Critical vulnerability impacting Microsoft .NET Framework "
            "- CVE-2026-142748"
        ),
        subject="microsoft",
        raw_body=(
            "<p>critical vulnerability affecting Microsoft .NET Framework. "
            "CWE-94. CVSS base score 9.8. Microsoft has released security updates.</p>"
        ),
    )
    session.add(threat)
    session.flush()

    cves = enrich.enrich_threat(session, threat)
    session.commit()

    assert len(cves.created) == 1
    cve = cves.created[0]
    assert cve.cve_id == "CVE-2026-142748"
    assert cve.cwe == "CWE-94"
    assert cve.cvss_score == 9.8
    assert cve.severity == "critical"
    assert cve.threat_id == threat.id


def test_enrich_threat_without_cve_returns_empty(session) -> None:
    threat = _threat(nid=11, title="Advisory without a CVE", raw_body="<p>nothing</p>")
    session.add(threat)
    session.flush()
    result = enrich.enrich_threat(session, threat)
    assert result.created == []
    assert result.updated == []
