"""Ingestion service.

Fetches the Cyber Centre threat feed and upserts records, tracking which ones
are genuinely new. Shared by the scheduled Azure Container Apps Job and the
manual "Refresh" endpoint.
"""

from __future__ import annotations

import hashlib
import logging
from urllib.parse import urlparse

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import __version__
from ..config import Settings, get_settings
from ..models import RefreshRun, Threat, utcnow
from . import enrich, matching

logger = logging.getLogger(__name__)

#: Outbound User-Agent, kept in sync with the application version.
USER_AGENT = f"CVE-Checker/{__version__} (+https://www.cyber.gc.ca)"


class IngestError(RuntimeError):
    """Raised when ingestion cannot proceed safely."""


def validate_upstream_url(url: str, allowlist: tuple[str, ...]) -> None:
    """Ensure the upstream URL is HTTPS and its host is allowlisted (anti-SSRF)."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise IngestError("Upstream URL must use HTTPS.")
    if parsed.hostname not in allowlist:
        raise IngestError(
            f"Upstream host '{parsed.hostname}' is not in the allowlist."
        )


def _join_body(body: object) -> str:
    """Normalise the ``body`` field, which may be a string or list of strings."""
    if body is None:
        return ""
    if isinstance(body, str):
        return body
    if isinstance(body, list):
        return "\n".join(str(part) for part in body if part)
    return str(body)


def compute_content_hash(record: dict, body: str) -> str:
    """Hash the fields that, when changed, indicate a meaningful update."""
    parts = [
        str(record.get("title", "")),
        body,
        str(record.get("date_modified_ts", "")),
        str(record.get("moderation_state", "")),
    ]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def fetch_threats(
    *,
    client: httpx.Client | None = None,
    settings: Settings | None = None,
) -> list[dict]:
    """Fetch the raw threat records from the upstream API."""
    settings = settings or get_settings()
    validate_upstream_url(settings.cyber_api_url, settings.upstream_host_allowlist)

    owns_client = client is None
    if owns_client:
        # The upstream URL is validated against the host allowlist before the
        # fetch, but a redirect target is not. Refusing redirects keeps every
        # request on the allowlisted host (SSRF protection).
        client = httpx.Client(
            timeout=settings.http_timeout_seconds,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )
    try:
        response = client.get(settings.cyber_api_url, params={"lang": "en"})
        response.raise_for_status()
        if len(response.content) > settings.http_max_response_bytes:
            raise IngestError("Upstream response exceeded the size limit.")
        payload = response.json()
    except httpx.HTTPError as exc:
        raise IngestError(f"Failed to fetch advisories: {exc}") from exc
    except ValueError as exc:
        raise IngestError("Upstream API did not return valid JSON.") from exc
    finally:
        if owns_client:
            client.close()

    if not isinstance(payload, dict) or payload.get("ERROR"):
        raise IngestError("Upstream API returned an error payload.")
    records = payload.get("response")
    if not isinstance(records, list):
        raise IngestError("Upstream API response is missing the 'response' list.")
    return records


def upsert_threats(db: Session, records: list[dict]) -> dict[str, int]:
    """Insert new threats and update changed ones.

    Deduplication key is ``nid`` (the upstream node id). A threat is treated as
    "updated" only when its content hash changes, so re-seeing the same payload
    is counted as ``unchanged`` and no writes occur. Returns a counts dict.
    """
    now = utcnow()
    counts = {
        "new": 0,
        "updated": 0,
        "unchanged": 0,
        "skipped": 0,
        "new_cves": 0,
        "updated_cves": 0,
    }

    for record in records:
        # Guard against malformed entries in the upstream payload.
        if not isinstance(record, dict):
            counts["skipped"] += 1
            continue
        nid = record.get("nid")
        if not isinstance(nid, int):
            counts["skipped"] += 1
            continue

        state = record.get("moderation_state") or "published"
        if state != "published":
            # Archived / draft content is not surfaced.
            counts["skipped"] += 1
            continue

        body = _join_body(record.get("body"))
        content_hash = compute_content_hash(record, body)

        existing = db.scalar(select(Threat).where(Threat.nid == nid))
        if existing is None:
            # First time we have seen this advisory: insert and enrich it.
            threat = Threat(
                nid=nid,
                uuid=record.get("uuid"),
                serial_number=record.get("serial_number"),
                alert_type=record.get("alert_type"),
                title=str(record.get("title") or ""),
                url=record.get("url"),
                subject=record.get("subject"),
                lang=record.get("lang") or "en",
                moderation_state=state,
                date_created=record.get("date_created"),
                date_modified_ts=record.get("date_modified_ts"),
                summary=record.get("summary"),
                raw_body=body,
                content_hash=content_hash,
                is_new=True,
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(threat)
            db.flush()  # assign threat.id before enriching
            result = enrich.enrich_threat(db, threat)
            counts["new_cves"] += len(result.created)
            counts["new"] += 1
        else:
            existing.last_seen_at = now
            if existing.content_hash != content_hash:
                # Content changed (e.g. "Update 1"): refresh and re-enrich.
                existing.title = str(record.get("title") or existing.title)
                existing.summary = record.get("summary") or existing.summary
                existing.raw_body = body
                existing.content_hash = content_hash
                existing.date_modified_ts = record.get("date_modified_ts")
                existing.moderation_state = state
                existing.is_new = False
                result = enrich.enrich_threat(db, existing)
                counts["updated_cves"] += len(result.updated)
                counts["updated"] += 1
            else:
                # Identical to what we already stored: no write needed.
                counts["unchanged"] += 1

    db.flush()
    return counts


def run_ingest(
    db: Session,
    *,
    trigger: str = "manual",
    actor: str | None = None,
    client: httpx.Client | None = None,
    settings: Settings | None = None,
    auto_match: bool = True,
) -> RefreshRun:
    """Execute one ingestion run and persist its outcome.

    When ``auto_match`` is true and the run introduced new CVEs, the matching
    engine is executed immediately so that findings appear as soon as a new CVE
    is added.
    """
    settings = settings or get_settings()
    run = RefreshRun(
        trigger=trigger,
        status="running",
        triggered_by=actor,
        started_at=utcnow(),
    )
    db.add(run)
    db.commit()

    try:
        records = fetch_threats(client=client, settings=settings)
        run.total_fetched = len(records)
        counts = upsert_threats(db, records)
        run.new_count = counts["new"]
        run.updated_count = counts["updated"]
        run.unchanged_count = counts["unchanged"]
        run.skipped_count = counts["skipped"]

        # Match as soon as a new CVE is added (UC-5 auto-trigger).
        if auto_match and counts["new_cves"] > 0:
            match_result = matching.run_matching(db)
            run.matched_count = match_result["created"]
            logger.info(
                "Auto-matched %s new CVE(s) against %s item(s): %s new finding(s)",
                counts["new_cves"],
                match_result["items"],
                match_result["created"],
            )

        run.status = "success"
    except Exception as exc:  # noqa: BLE001 - recorded and re-raised
        run.status = "failed"
        run.error = str(exc)
        # Stamp finished_at before the failure commit so a failed run is not
        # left looking like it is still running.
        run.finished_at = utcnow()
        db.commit()
        logger.exception("Ingestion run %s failed", run.id)
        raise

    run.finished_at = utcnow()
    db.commit()
    db.refresh(run)
    logger.info(
        "Ingestion run %s (%s): new=%s updated=%s unchanged=%s skipped=%s matched=%s",
        run.id,
        trigger,
        run.new_count,
        run.updated_count,
        run.unchanged_count,
        run.skipped_count,
        run.matched_count,
    )
    return run
