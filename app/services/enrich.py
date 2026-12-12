"""Advisory enrichment.

Turns a raw :class:`~app.models.Threat` (title + HTML body) into structured
:class:`~app.models.Cve` rows: CVE id, CWE, severity, CVSS, affected products,
and remediation guidance.

Extraction is intentionally deterministic and conservative. Anything the
heuristics cannot confidently determine is left ``None`` rather than guessed, so
downstream matching can flag it for human review.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from ..models import Cve, Threat
from ..security import html_to_text

# --- Extraction patterns ---------------------------------------------------
# CVE ids look like CVE-2026-142748 (4-digit year, 4+ digit sequence).
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
# Weakness ids, e.g. CWE-94.
CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)
# A CVSS score, either "CVSS ... 9.8" or "base score of 9.8".
CVSS_RE = re.compile(
    r"(?:cvss[^\d]{0,40}?|base score of\s*)(\d{1,2}\.\d)", re.IGNORECASE
)

# Phrases that introduce an affected product, e.g. "impacting Apache Tomcat".
PRODUCT_PHRASE_RE = re.compile(
    r"(?:affecting|affects|impacting|impacts|vulnerability in|vulnerabilities in|"
    r"flaw in|issue in|bug in)\s+([A-Za-z0-9][A-Za-z0-9 ._\-/&+]{2,60})",
    re.IGNORECASE,
)

# Checked in order, so the most severe keyword present wins.
_SEVERITY_ORDER = ("critical", "high", "moderate", "medium", "low")

# Trailing words stripped repeatedly from a candidate product name.
_PRODUCT_STOPWORDS = re.compile(
    r"\s+(?:applications?|servers?|versions?|systems?|devices?|software|"
    r"products?|customers?|organizations?|users?|running|hosted|and|or|that|"
    r"which|on|in|for|with|the|this|is|are|were|was|may|could|can|has|have|"
    r"following|affected|listed|below|above)$",
    re.IGNORECASE,
)

#: Values that are never real product names (e.g. the vendor "subject" can be
#: the literal string "other").
_PRODUCT_DENYLIST = {
    "other",
    "unknown",
    "various",
    "none",
    "n/a",
    "the",
    "following",
    "affected",
    "listed",
}

_REMEDIATION_KEYWORDS = (
    "update",
    "upgrade",
    "patch",
    "mitigat",
    "remediat",
    "workaround",
    "security update",
    "apply the",
)


def extract_cve_ids(*texts: str) -> list[str]:
    """Return the sorted, de-duplicated CVE ids found in the given texts."""
    found: set[str] = set()
    for text in texts:
        if text:
            found.update(match.upper() for match in CVE_RE.findall(text))
    return sorted(found)


def extract_cwe(text: str | None) -> str | None:
    """Return the first CWE id in ``text`` (upper-cased), or ``None``."""
    if not text:
        return None
    match = CWE_RE.search(text)
    return match.group(0).upper() if match else None


def extract_cvss(text: str | None) -> float | None:
    """Return the CVSS base score found in ``text``, or ``None``.

    Scores outside the valid 0.0-10.0 range are treated as a miss.
    """
    if not text:
        return None
    match = CVSS_RE.search(text)
    if not match:
        return None
    try:
        score = float(match.group(1))
    except ValueError:  # pragma: no cover - defensive
        return None
    if 0.0 <= score <= 10.0:
        return score
    return None


def extract_severity(text: str | None) -> str | None:
    """Best-effort severity from keyword presence (highest wins).

    Note this is a keyword heuristic: a phrase such as "not critical" would still
    report ``critical``. That is acceptable because matching flags uncertain
    results for review.
    """
    if not text:
        return None
    lowered = text.lower()
    for level in _SEVERITY_ORDER:
        if re.search(rf"\b{level}\b", lowered):
            # Normalise the "moderate" synonym to the canonical "medium".
            return "medium" if level in {"moderate", "medium"} else level
    return None


def _clean_product(value: str) -> str:
    """Trim trailing filler words (e.g. "and", "applications") from a product."""
    value = value.strip(" .,;:-")
    previous = None
    # Strip repeatedly because words can stack, e.g. "X and applications".
    while value and value != previous:
        previous = value
        value = _PRODUCT_STOPWORDS.sub("", value).strip(" .,;:-")
    return value


def extract_affected_products(
    title: str | None,
    subject: str | None,
    text: str | None,
) -> list[str]:
    """Heuristically extract affected product names.

    Combines the vendor ``subject`` field, phrases such as "impacting X" from the
    body, and the text between "impacting"/"affecting" and the CVE reference in
    the title.
    """
    products: list[str] = []
    seen: set[str] = set()

    def add(candidate: str | None) -> None:
        """Add a cleaned candidate product name, skipping noise/duplicates."""
        if not candidate:
            return
        cleaned = _clean_product(candidate)
        if len(cleaned) < 2:
            return
        key = cleaned.lower()
        if key in _PRODUCT_DENYLIST:
            return
        if key not in seen:
            seen.add(key)
            products.append(cleaned)

    if subject:
        add(subject)

    haystack = text or ""
    for match in PRODUCT_PHRASE_RE.finditer(haystack):
        add(match.group(1))
        if len(products) >= 12:
            break

    if title:
        # e.g. "Critical vulnerability impacting Microsoft .NET Framework ... - CVE-..."
        title_without_cve = CVE_RE.sub("", title)
        title_without_cve = title_without_cve.split(" - ")[0]
        for match in PRODUCT_PHRASE_RE.finditer(title_without_cve):
            add(match.group(1))

    return products[:12]


def extract_remediation(text: str | None, max_sentences: int = 3) -> str | None:
    """Return the first few sentences that mention remediation guidance."""
    if not text:
        return None
    # Split on sentence boundaries (a whitespace run following ., ! or ?).
    sentences = re.split(r"(?<=[.!?])\s+", text)
    picked: list[str] = []
    for sentence in sentences:
        lowered = sentence.lower()
        if any(keyword in lowered for keyword in _REMEDIATION_KEYWORDS):
            picked.append(sentence.strip())
        if len(picked) >= max_sentences:
            break
    if not picked:
        return None
    return " ".join(picked)[:2000]


def build_description(text: str | None, max_chars: int = 4000) -> str | None:
    """A trimmed plain-text description derived from the advisory body."""
    if not text:
        return None
    collapsed = re.sub(r"\s+", " ", text).strip()
    if not collapsed:
        return None
    return collapsed[:max_chars]


@dataclass
class EnrichResult:
    """CVEs created or updated while enriching a threat."""

    created: list[Cve] = field(default_factory=list)
    updated: list[Cve] = field(default_factory=list)


def enrich_threat(db: Session, threat: Threat) -> EnrichResult:
    """Create or update :class:`Cve` rows for a threat.

    Returns an :class:`EnrichResult` describing which CVEs were created versus
    updated, so callers can react to genuinely new CVEs.
    """
    plain = html_to_text(threat.raw_body) or ""
    combined = " ".join(filter(None, [threat.title, threat.summary, plain]))

    cve_ids = extract_cve_ids(threat.title or "", plain)
    if not cve_ids:
        return EnrichResult()

    cwe = extract_cwe(combined)
    severity = extract_severity(combined)
    cvss = extract_cvss(combined)
    products = extract_affected_products(threat.title, threat.subject, plain)
    remediation = extract_remediation(plain)
    description = build_description(plain)

    result = EnrichResult()
    for cve_id in cve_ids:
        existing = (
            db.query(Cve).filter(Cve.cve_id == cve_id).one_or_none()
        )
        if existing is None:
            cve = Cve(
                cve_id=cve_id,
                threat_id=threat.id,
                title=threat.title,
                description=description,
                cwe=cwe,
                severity=severity,
                cvss_score=cvss,
                affected_products=products,
                remediation=remediation,
                source_url=threat.url,
                published_at=threat.date_modified_ts,
            )
            db.add(cve)
            result.created.append(cve)
        else:
            # Keep the most recent advisory text but never clear good data.
            existing.title = threat.title or existing.title
            existing.description = description or existing.description
            existing.cwe = cwe or existing.cwe
            existing.severity = severity or existing.severity
            existing.cvss_score = cvss if cvss is not None else existing.cvss_score
            if products:
                existing.affected_products = products
            existing.remediation = remediation or existing.remediation
            existing.source_url = threat.url or existing.source_url
            existing.published_at = threat.date_modified_ts or existing.published_at
            result.updated.append(existing)
    db.flush()
    return result
