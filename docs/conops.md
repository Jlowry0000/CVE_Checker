# Concept of Operations (CONOPS)

## 1. Purpose

CVE Checker gives an IT/security team a single, low-effort view of newly
published vulnerabilities from the **Canadian Centre for Cyber Security** and
whether those vulnerabilities affect the software the organisation actually
runs.

## 2. Scope

**In scope**
- Monitoring the Cyber Centre Alerts & Advisories feed.
- Extracting and explaining CVEs from published advisories.
- Maintaining an inventory of software (the "MS list").
- Producing findings that link CVEs to inventory items.

**Out of scope**
- Automated remediation / patching.
- Real-time (sub-hourly) monitoring.
- Vulnerability scanning of hosts (the inventory is provided, not discovered).
- Non-Cyber-Centre data sources (extensible later).

## 3. Users and roles

| Role | Entra app role | Capabilities |
|---|---|---|
| Viewer | `Viewer` | View dashboards, CVEs, findings, refresh history |
| Admin | `Admin` | Everything a Viewer can do, plus: manual refresh, upload/activate/delete inventories, run matching |
| Scheduler | (system) | Runs the hourly ingestion job; no interactive login |

Administrators are the IT/security staff who own the software inventory.
Viewers are analysts, asset owners, and management who consume the output.

## 4. Operational concept

### 4.1 Scheduled ingestion (normal operation)
- A Container Apps **Job** runs on the cron schedule `0 * * * *` (hourly, UTC).
- It calls the Cyber Centre feed, keeps only `published` records, and upserts
  them keyed on `nid` (`uuid` is stored for reference only).
- Records never seen before are stored as **new**; changed records are
  **updated**; unchanged records are counted but not rewritten.
- Every run is recorded in `refresh_run` with counts and status.

### 4.2 Manual refresh
- An Admin presses **Refresh now** (UI) or calls `POST /api/refresh`.
- This executes the same ingestion path as the scheduled job.
- Used when a critical advisory is expected and the operator does not want to
  wait for the next hourly tick.

### 4.3 Inventory management
- An Admin provides the software list either by **uploading a CSV** or by
  **importing from an HTTPS URL** (e.g. a published CSV export).
- URL imports are validated: HTTPS only, the host must resolve to a public
  address, and an optional allowlist can restrict permitted hosts.
- Uploading/importing with "make active" deactivates prior inventories so
  matching always uses one authoritative list.
- Inventories are versioned; old ones remain queryable until deleted.
- Importing an inventory triggers matching immediately.

### 4.4 Matching
- Matching runs **automatically whenever a new CVE is ingested**, and can also
  be run manually (`POST /api/findings/run`).
- Each CVE's affected products are compared to each active inventory item.
- Exact name matches are `exact`; close matches are `fuzzy` and flagged
  **needs review** so a human confirms.

### 4.5 Triage (Viewer)
- Viewers open the dashboard, filter CVEs by severity, read the issue summary and
  remediation, and review findings (which assets are implicated).

## 5. Operating environment

- **Hosting:** Azure Container Apps (web app + scheduled job), PostgreSQL,
  Key Vault, ACR, Log Analytics.
- **Identity:** Microsoft Entra ID (Easy Auth); app roles `Admin`, `Viewer`.
- **Network:** HTTPS ingress only; outbound egress to `www.cyber.gc.ca`.
- **Cadence:** ingestion hourly; matching on demand.

## 6. Support and escalation

| Situation | Action |
|---|---|
| Ingestion failing | Check `refresh_run.error`, Log Analytics, and upstream availability |
| Feed schema change | Inspect the raw payload; adjust `app/services/ingest.py` parsing |
| False-positive findings | Confirm with the advisory; tuning threshold is `CVECHK_FUZZY_MATCH_THRESHOLD` |
| Suspected security incident | Follow `SECURITY.md` and the organisation IR process |

## 7. Assumptions and constraints

- The Cyber Centre feed is authoritative and available.
- The inventory CSV is accurate; matching is name-based and advisory version
  ranges are not always machine-readable, so fuzzy matches require review.
- One active inventory at a time.
- Timezone for the cron schedule is UTC.

## 8. Future considerations

- Version-range-aware matching from vendor advisories.
- Optional LLM plain-language summaries (configurable, currently off).
- Private networking (VNet integration, private endpoints) for PostgreSQL.
- Notifications (email/Teams) on new critical CVEs affecting inventory.
