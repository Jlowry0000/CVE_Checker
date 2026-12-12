# CVE Checker

A containerized service that monitors the **Canadian Centre for Cyber Security**
[Alerts and advisories](https://www.cyber.gc.ca/en/alerts-advisories) feed,
extracts and explains new CVEs, and matches them against an organisation's
software inventory ("MS list").

It runs on **Azure Container Apps** (ACA) and uses **Entra ID** for
authentication with two roles: **Admin** and **Viewer**.

---

## What it does

1. **Ingest** — every hour (and on demand via a *Refresh now* button) it polls the
   Cyber Centre JSON feed and stores new records and updates changed ones
   (deduplicated on `nid`; `uuid` is stored for reference).
2. **Understand** — each advisory is parsed into structured fields: CVE id, CWE,
   severity, CVSS, affected products, and remediation guidance.
3. **Match** — the affected products are compared against an uploaded software
   inventory to produce **findings** (which of your apps may be affected).
   Matching also runs **automatically whenever a new CVE is ingested**, so
   findings appear without manual intervention.

## Architecture at a glance

```
                    ┌──────────────────────────┐
   Entra ID ──────► │  Container App (web/API) │ ◄──── Admin uploads MS list (CSV)
   (Easy Auth)      │  FastAPI + Jinja UI      │
                    └───────────┬──────────────┘
                                │
   Cyber Centre API ──► ┌───────▼────────┐   hourly cron
   /api/cccs/threats    │ Container Apps │───────────────┐
                        │      Job       │               │
                        └───────┬────────┘               │
                                │                        │
                          ┌─────▼────────────────────────▼─────┐
                          │   PostgreSQL (threats, CVEs,        │
                          │   inventories, findings, audit)     │
                          └─────────────────────────────────────┘
```

See [`docs/architecture.md`](docs/architecture.md) for C4 diagrams, the data
model, and sequence diagrams, and [`docs/diagrams/`](docs/diagrams) for the
editable draw.io sources.

## Documentation

| Document | Description |
|---|---|
| [docs/conops.md](docs/conops.md) | Concept of operations, roles, workflows |
| [docs/use-cases.md](docs/use-cases.md) | Detailed use cases |
| [docs/architecture.md](docs/architecture.md) | Architecture, data model, ADRs |
| [docs/install.md](docs/install.md) | Local + Azure installation |
| [docs/security.md](docs/security.md) | Threat model and OWASP ASVS mapping |
| [SECURITY.md](SECURITY.md) | Vulnerability disclosure |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Development workflow |

## Quick start (local)

```bash
# 1. Create a virtual environment and install dependencies
uv venv .venv --python 3.12
uv pip install -r requirements-dev.txt

# 2. Run with SQLite (zero external dependencies) and dev auth
export CVECHK_DEV_AUTH_ENABLED=true
.venv/bin/python -m uvicorn app.main:app --reload --port 8000
```

Open <http://localhost:8000>. In dev mode you are automatically an Admin.

To use PostgreSQL instead:

```bash
docker compose up --build      # app on :8000, postgres on :5432
```

## Configuration

All settings use the `CVECHK_` prefix. See [`.env.example`](.env.example) for
the full list. Key settings:

| Variable | Default | Notes |
|---|---|---|
| `CVECHK_DATABASE_URL` | `sqlite+pysqlite:///./cve_checker.db` | PostgreSQL in Azure |
| `CVECHK_DEV_AUTH_ENABLED` | `false` | Dev-only admin login; **off by default**, ignored in production |
| `CVECHK_ADMIN_ROLE` / `CVECHK_VIEWER_ROLE` | `Admin` / `Viewer` | Entra app roles |
| `CVECHK_REFRESH_INTERVAL_HOURS` | `1` | Informational; the cron job drives the schedule |
| `CVECHK_INVENTORY_URL_ALLOWLIST` | (empty) | Allowlist of hosts for URL imports (**required in production**) |
| `CVECHK_MAX_REQUEST_BYTES` | `12582912` | Hard cap on request bodies (413) |
| `CVECHK_LLM_ENABLED` | `false` | Reserved — LLM summaries are **not yet implemented** |

## API

| Method | Path | Role | Purpose |
|---|---|---|---|
| `GET` | `/healthz`, `/health`, `/readyz`, `/ready` | public | Probes (aliases) |
| `GET` | `/favicon.ico` | public | Site icon |
| `GET` | `/api/me` | any | Current user + roles |
| `POST` | `/api/refresh` | Admin | Trigger ingestion now |
| `GET` | `/api/refresh/runs` | Viewer | Ingestion history |
| `GET` | `/api/cves` | Viewer | List/search CVEs |
| `GET` | `/api/cves/{cve_id}` | Viewer | CVE detail |
| `POST` | `/api/inventory/lists` | Admin | Upload an MS list (CSV file) |
| `POST` | `/api/inventory/lists/from-url` | Admin | Import an MS list from a URL |
| `GET` | `/api/inventory/lists` | Viewer | List inventories |
| `GET` | `/api/inventory/lists/{id}/items` | Viewer | Inventory rows |
| `POST` | `/api/inventory/lists/{id}/activate` | Admin | Set active inventory |
| `DELETE` | `/api/inventory/lists/{id}` | Admin | Delete an inventory |
| `POST` | `/api/findings/run` | Admin | Run matching |
| `GET` | `/api/findings` | Viewer | List findings |

Interactive OpenAPI docs — including request bodies and query parameters — are
served at `/api/docs` in non-production environments (disabled in production).

### MS list CSV format

```csv
product,version,vendor,hostname,asset_id,notes
Microsoft .NET Framework,4.8,Microsoft,app01,srv-001,
Apache HTTP Server,2.4.1,Apache,web01,srv-002,
```

`product` is required. Common header aliases (e.g. `name`, `ver`, `publisher`)
are accepted.

The list can be **uploaded as a file** or **imported from an HTTPS URL**
(`POST /api/inventory/lists/from-url`). URL imports are SSRF-protected: HTTPS
only, non-public addresses blocked, and hosts can be restricted with
`CVECHK_INVENTORY_URL_ALLOWLIST`. Importing an inventory runs matching
immediately.

## Data source

`GET https://www.cyber.gc.ca/api/cccs/threats/v1/get?lang=en`

The URL is configurable (`CVECHK_CYBER_API_URL`) but its host must be in
`CVECHK_UPSTREAM_HOST_ALLOWLIST`; it is re-validated before every fetch
(anti-SSRF). Records with `moderation_state == "published"` **or no state** are
ingested; any other state is skipped.

## Development

```bash
make test        # pytest
make lint        # ruff
make security    # bandit + pip-audit
make run         # local uvicorn
make migrate     # alembic upgrade head
```

## Project layout

```
app/            FastAPI app, routers, models, services
app/services/   ingest, enrich, matching, inventory
app/jobs/       scheduled ingestion entrypoint (ACA Job)
app/templates/  Jinja2 UI
alembic/        database migrations
bicep/          Azure infrastructure as code
tests/          pytest suite
docs/           CONOPS, architecture, install, security, use cases
```

## Branding

The favicon and colour scheme follow the Government of Canada **GCWeb** theme
used by the Canada School of Public Service (CSPS):

* `app/static/favicon.ico` — the CSPS/GCWeb site icon
  (`https://www.csps-efpc.gc.ca/GCWeb/assets/favicon.ico`).
* Colours — the design tokens at the top of `app/static/style.css`
  (navy `#26374a`, purple `#3f2a56`, links `#335075`, etc.).

To re-brand, replace the icon and adjust the `:root` tokens.

## License

Internal use. Add a license before distributing.
