# Architecture

## 1. Overview

CVE Checker is a single container image deployed two ways on Azure Container
Apps: as a long-running **Container App** (web UI + JSON API) and as a scheduled
**Container Apps Job** (hourly ingestion). Both share a PostgreSQL database.
Authentication is delegated to Entra ID via Container Apps built-in auth.

## 2. C4 — Level 1: System context

```
        ┌───────────────┐         uses          ┌──────────────────────────┐
        │  Viewer/Admin │ ────────────────────► │        CVE Checker       │
        │  (Entra ID)   │ ◄──── findings ────── │  (Container Apps)        │
        └───────────────┘                       └───────────┬──────────────┘
                                                            │ polls (HTTPS)
                                                            ▼
                                          ┌──────────────────────────────────┐
                                          │ Canadian Centre for Cyber        │
                                          │ Security — Alerts & Advisories   │
                                          │ /api/cccs/threats/v1/get         │
                                          └──────────────────────────────────┘
```

## 3. C4 — Level 2: Containers

| Container | Technology | Responsibility |
|---|---|---|
| Web/API app | FastAPI + Jinja2 + Uvicorn | UI, REST API, auth enforcement, matching trigger |
| Ingestion job | Same image, `python -m app.jobs.run_ingest` | Hourly fetch + dedupe + enrich |
| Database | PostgreSQL | Threats, CVEs, inventories, findings, audit, runs |
| Key Vault | Azure Key Vault | Secrets (DB URL, AAD secret) |
| Registry | Azure Container Registry | Image storage |
| Identity | Entra ID + Easy Auth | Authentication and app roles |

## 4. C4 — Level 3: Components (application)

```
app/
├── main.py            FastAPI app factory, middleware, routers, lifespan
├── config.py          Settings (pydantic-settings), SSRF allowlist
├── db.py              Engine/session management
├── models.py          ORM models
├── schemas.py         API request/response models
├── auth.py            Easy Auth principal parsing, role dependencies
├── security.py        HTML sanitization, headers, CSV validation
├── audit.py           Audit log helper
├── logging_config.py  Logging setup
├── templating.py      Jinja2 environment + sanitize filter
├── routers/
│   ├── health.py      /healthz, /readyz
│   ├── account.py     /api/me
│   ├── refresh.py     POST /api/refresh, GET /api/refresh/runs
│   ├── cves.py        /api/cves
│   ├── inventory.py   /api/inventory/*
│   ├── findings.py    /api/findings/*
│   └── ui.py          /, /cves/{id}, /findings, /admin
├── services/
│   ├── ingest.py      fetch + upsert + run bookkeeping
│   ├── enrich.py      CVE/CWE/severity/CVSS/products/remediation extraction
│   ├── matching.py    normalise + compare inventory vs CVEs
│   └── inventory.py   fetch inventory from URL + persist lists
└── jobs/run_ingest.py Scheduled-job entrypoint
```

## 5. Data model (ER)

```
threat 1───* cve 1───* finding *───1 inventory_item *───1 inventory_list
refresh_run (standalone)      audit_log (standalone)
```

| Table | Key columns |
|---|---|
| `threat` | `nid` (unique), `uuid`, `serial_number`, `title`, `subject`, `raw_body`, `content_hash`, `is_new`, `first_seen_at` |
| `cve` | `cve_id` (unique), `threat_id`, `severity`, `cvss_score`, `cwe`, `affected_products` (JSON), `remediation` |
| `inventory_list` | `name`, `uploaded_by`, `row_count`, `is_active`, `content_sha256` |
| `inventory_item` | `list_id`, `product`, `version`, `vendor`, `hostname`, `asset_id` |
| `finding` | `cve_id`, `inventory_item_id`, `match_type`, `confidence`, `needs_review` (unique on cve+item) |
| `refresh_run` | `trigger`, `status`, counts, `error` |
| `audit_log` | `actor`, `action`, `target`, `detail`, `client_ip` |

## 6. Sequence — scheduled ingestion

```
Scheduler → Job: run_ingest()
Job → DB: insert refresh_run(status=running)
Job → Cyber Centre: GET /api/cccs/threats/v1/get?lang=en
Cyber Centre → Job: JSON { response: [...] }
loop each record (published)
  Job → DB: select threat by nid
  alt new      → insert threat + enrich → insert cve(s)
  alt changed  → update threat + re-enrich
  alt same     → skip
end
Job → DB: update refresh_run(status=success, counts)
Job: exit 0
```

## 7. Sequence — manual refresh (Admin)

```
Admin → App: POST /api/refresh
App → auth: require role Admin
App → Job-path: run_ingest(trigger=manual, actor=admin)
App → DB: audit_log(refresh.manual)
App → Admin: 200 RefreshRun
```

## 8. Sequence — upload + match

```
Admin → App: POST /api/inventory/lists (CSV)
App → security: parse_inventory_csv (validate)
App → DB: insert inventory_list + items (deactivate others)
App → Admin: 201

Admin → App: POST /api/findings/run
App → matching: for each active item × cve → best_match
App → DB: upsert findings
App → Admin: 200 summary
Viewer → App: GET /api/findings
```

## 9. Architecture decisions (ADRs)

### ADR-0001 — Use the Cyber Centre JSON API, not HTML scraping
The listing page is a ~22 MB Angular SSR document. The app calls the underlying
JSON endpoint (`/api/cccs/threats/v1/get`), which is smaller and structured.
**Consequence:** parsing is stable; a schema change in the feed is the main risk
(mitigated by validation and tests).

### ADR-0002 — PostgreSQL as the datastore
ACA is stateless. PostgreSQL gives us relational integrity for CVE↔inventory
matching, JSON columns for flexible product lists, and a managed Azure offering.
**Alternatives:** SQLite on Azure Files (single-writer), Cosmos DB (cost
variance). Rejected for scalability/simplicity trade-offs.

### ADR-0003 — Separate scheduled job for ingestion
Running ingestion in-process risks duplicate/overlapping runs across replicas.
An ACA **Job** with cron runs exactly once per tick and isolates failures.
**Consequence:** the manual refresh reuses the same code path for parity.

### ADR-0004 — Entra ID app roles via Easy Auth
Platform-level authentication removes token-handling code from the app; roles
arrive as claims in `X-MS-CLIENT-PRINCIPAL`.
**Consequence:** authorization is enforced server-side per endpoint. The header
is trusted only because Easy Auth strips any client-supplied copy — never expose
the container directly (see `docs/security.md` §4, Trust model).

### ADR-0005 — Deterministic enrichment with optional LLM
Extraction is regex/heuristic and conservative (unknown → `None`), so results are
testable and reproducible. LLM summaries are **planned but not implemented**
(the config and the `llm_summary` column exist for future use).
**Consequence:** some fields may be missing; matching flags uncertainty.

### ADR-0006 — Name-based matching with explicit review flag
Advisory version ranges are not reliably machine-readable, so matching is
name-based. Fuzzy matches are flagged `needs_review` rather than auto-confirmed.
**Consequence:** fewer false negatives, at the cost of manual review.

### ADR-0007 — Single container image, two entrypoints
The web app and the job share one image and one codebase, differing only in the
container command. **Consequence:** one build artifact, consistent behaviour.

## 10. Non-functional characteristics

- **Performance:** the full feed (tens of MB, ~6.6k records) is ingested in
  seconds; matching preloads existing findings and precomputes normalized names,
  but remains O(items × CVEs) in Python — run very large inventories as a
  background job and cap the work per run.
- **Scalability:** web app scales 1–3 replicas; the job is single-parallelism.
- **Availability:** managed PostgreSQL and Container Apps; readiness probe gates
  traffic.
- **Observability:** structured logs to Log Analytics; `refresh_run` history;
  audit log.
- **Security:** see [security.md](security.md).
