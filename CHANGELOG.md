# Changelog

All notable changes to this project are documented here.

## [0.1.3] - 2026-12-12

Post-review hardening (multi-agent security, QA, UI/accessibility,
maintainability, and documentation review).

### Security
- **Dev auth is now OFF by default** (opt-in). Startup warnings are logged when
  dev auth is enabled and when production runs with an empty URL allowlist.
- **CSRF hardening:** unsafe methods (POST/PUT/PATCH/DELETE) with a cross-origin
  `Origin` header are rejected (403).
- **Request body size cap** (`CVECHK_MAX_REQUEST_BYTES`) enforced before parsing
  (413).
- **UI pages require the Viewer role** (`/`, `/cves/{id}`, `/findings`), matching
  the API.
- API docs/OpenAPI are **disabled in production**.
- Inventory URL import **fails closed in production** without an allowlist;
  ingest no longer follows redirects; the advisory source link is validated.
- Error responses no longer echo internal detail (logged server-side).
- CSV hardening: oversized fields return 400; deterministic column-alias
  resolution; per-field length limits.

### Fixed
- **Matching**: removed the N+1 query (findings preloaded, names precomputed) —
  large inventories no longer block for minutes.
- Huge `offset`/`list_id` now return 422 instead of 500.
- Failed ingestion runs now record `finished_at`.
- Unknown CVE/path now returns an HTML error page instead of raw JSON.

### Accessibility / UI (WCAG 2.1 AA)
- Contrast fixes (muted text, severity chips, input borders); async status
  messages are live regions; reflow at 320px; skip link; table `caption`/`scope`;
  `aria-current`; long-text rendering; `aria-busy` on action buttons.

### Changed
- Version single-sourced; migrations are now exercised by a test
  (`alembic upgrade head` vs. `Base.metadata`).
- Infrastructure: the Container App and Job secrets (`database-url`,
  `aad-client-secret`) are now **Key Vault references** read via managed
  identity, instead of inline secret values.

### Docs
- Corrected the deployment trust model, SSRF/XSS/sanitization claims, dedupe key
  (`nid`), 500→503 troubleshooting, LLM feature status, and component maps.

## [0.1.2] - 2026-12-12

### Fixed
- UI pages returning HTTP 500 when the database was created by an older
  version (missing the `refresh_run.matched_count` column). The app now:
  - logs a clear startup warning when the live schema differs from the models
    (`app.db.schema_problems`);
  - returns a helpful **503** ("run `alembic upgrade head`") instead of a bare
    500 when a request hits a stale schema.

## [0.1.1] - 2026-12-12

### Added
- Inventory ("MS list") import from a URL (`POST /api/inventory/lists/from-url`),
  SSRF-protected (HTTPS only, host allowlist, non-public addresses blocked,
  redirects not followed, size-capped).
- Automatic matching whenever a new CVE is ingested; the run records
  `matched_count`. Matching also runs immediately after an inventory is added.
- `/health` and `/ready` probe aliases; `GET /favicon.ico` (the CSPS/GCWeb site icon).
- Theme aligned to the Canada School of Public Service (CSPS) palette.

### Changed
- `refresh_run` gained a `matched_count` column (Alembic migration
  `396ccbcabd95`).

## [0.1.0] - 2026-12-12

### Added
- Hourly ingestion of the Canadian Centre for Cyber Security alerts/advisories
  feed, with deduplication on `nid`/`uuid` and a manual "Refresh now" action.
- Deterministic enrichment: CVE id, CWE, severity, CVSS, affected products, and
  remediation extraction.
- Software inventory ("MS list") CSV upload with validation and versioning.
- Matching engine producing `exact` and `fuzzy` (needs-review) findings.
- Entra ID authentication with `Admin` / `Viewer` roles via Easy Auth.
- FastAPI JSON API and a server-rendered Jinja2 UI.
- Alembic migrations, PostgreSQL support, Dockerfile, docker-compose.
- Azure Bicep IaC: Container App, Container Apps Job, ACR, PostgreSQL,
  Key Vault, managed identity, Easy Auth.
- Security controls: HTML sanitization, security headers, SSRF allowlist, audit
  logging, CI security gates.
- Documentation: CONOPS, use cases, architecture, install, security, diagrams.
- Test suite (75 tests) covering config, security, auth, enrichment, matching,
  ingestion, and all API endpoints.
