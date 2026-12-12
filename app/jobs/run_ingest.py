"""Entrypoint for the scheduled Azure Container Apps Job.

Runs one ingestion cycle and exits. Deployed as an ACA Job on a cron schedule
(``0 * * * *``), separate from the web app, so the hourly refresh never depends
on an inbound request and never runs twice concurrently.
"""

from __future__ import annotations

import sys

from ..config import get_settings
from ..db import configure_engine, create_all, get_session_factory
from ..logging_config import configure_logging
from ..services.ingest import IngestError, run_ingest


def main() -> int:
    """Run a single ingestion cycle. Returns a process exit code."""
    settings = get_settings()
    configure_logging("DEBUG" if settings.debug else "INFO")
    configure_engine(settings.database_url)
    if settings.auto_create_schema:
        create_all()

    session = get_session_factory()()
    try:
        run = run_ingest(session, trigger="scheduled", actor="scheduler")
        print(
            f"Ingestion complete: new={run.new_count} updated={run.updated_count} "
            f"unchanged={run.unchanged_count} skipped={run.skipped_count}"
        )
        return 0
    except IngestError as exc:
        print(f"Ingestion failed: {exc}", file=sys.stderr)
        return 1
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
