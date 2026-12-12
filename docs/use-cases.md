# Use Cases

Actors: **Admin**, **Viewer**, **Scheduler** (system), **Upstream** (Cyber Centre
feed).

---

## UC-1 — Ingest new advisories (scheduled)
**Actor:** Scheduler
**Trigger:** Cron `0 * * * *`
**Preconditions:** Database reachable; upstream host allowlisted.

**Main flow**
1. Job fetches `GET /api/cccs/threats/v1/get?lang=en`.
2. For each record with `moderation_state = published` (or no state):
   - Compute a content hash.
   - If `nid` is unknown → insert as **new**, then enrich.
   - If known and hash changed → **update**, re-enrich.
   - Else → **unchanged**.
3. Persist a `refresh_run` with counts and status.

**Postconditions:** New CVEs are available; run is auditable.
**Alternate:** Upstream error → run marked `failed` with the error recorded; the
job exits non-zero.

---

## UC-2 — Manually refresh
**Actor:** Admin
**Trigger:** *Refresh now* button or `POST /api/refresh`
**Preconditions:** Authenticated with `Admin`.

**Main flow**
1. Request triggers the UC-1 ingestion path with `trigger=manual`.
2. Response returns the run summary (new/updated/unchanged).
3. An audit entry (`refresh.manual`) is written.

**Alternate:** Upstream failure → `502` with a message; run recorded as `failed`.

---

## UC-3 — Understand a CVE ("what is the issue")
**Actor:** Viewer
**Trigger:** Opens a CVE detail page or `GET /api/cves/{id}`.

**Main flow**
1. System shows: CVE id, severity, CVSS, CWE, affected products, published date,
   source link, description, and remediation guidance.
2. LLM summaries are planned but not yet implemented.

**Postconditions:** The analyst understands impact and remediation.

---

## UC-4 — Provide a software inventory (MS list)
**Actor:** Admin
**Trigger:** Upload form / URL form on `/admin`, `POST /api/inventory/lists`
(file), or `POST /api/inventory/lists/from-url` (URL).

**Main flow (file)**
1. Admin selects a CSV and (optionally) marks it active.
2. System validates: UTF-8, size ≤ limit, rows ≤ limit, required `product` column.
3. System stores the list and its items; if "active", prior lists are deactivated.
4. Matching runs against the new inventory.
5. Audit entry (`inventory.upload`) written.

**Main flow (URL)**
1. Admin supplies an HTTPS URL to a CSV.
2. System validates the URL (HTTPS, host allowlist if configured, host must
   resolve to a public address) and fetches it within the size limit.
3. The fetched CSV is validated and stored as above.
4. Matching runs; audit entry (`inventory.import_url`) written.

**Alternate:** Validation or fetch fails → `400` with a specific message;
nothing stored.

---

## UC-5 — Run matching and review findings
**Actor:** Admin (run), Viewer (review)
**Trigger:** Automatic on new CVE ingestion, `POST /api/findings/run`, the
*Run matching* button, or immediately after an inventory is provided.

**Main flow**
1. For each active inventory item and each CVE, compare normalised names.
2. Exact match → `exact` finding; close match → `fuzzy` + `needs_review`.
3. Findings are upserted (idempotent) and linked to CVE and item.

**Postconditions:** `/findings` lists implicated assets.
**Alternate:** No active inventory → no items matched; message reports zero.

---

## UC-6 — View findings
**Actor:** Viewer
**Trigger:** `/findings` or `GET /api/findings`.

**Main flow**
1. Viewer sees CVE, severity, product, version, host, match type, confidence.
2. Can filter to `needs_review=true` to focus on uncertain matches.

---

## UC-7 — Manage inventories
**Actor:** Admin

**Variants**
- **Activate** an existing list (`POST /api/inventory/lists/{id}/activate`).
- **Delete** a list and its items/findings (`DELETE /api/inventory/lists/{id}`).
- Both write audit entries.

---

## UC-8 — Authorize access
**Actor:** Entra ID / Easy Auth
**Trigger:** Any request.

**Main flow**
1. Unauthenticated users are redirected to Entra ID login.
2. Easy Auth injects `X-MS-CLIENT-PRINCIPAL` with the user's claims/roles.
3. Endpoints require `Admin` or `Viewer` as appropriate; otherwise `403`.

**Alternate:** No principal → `401` (when dev auth is disabled).

---

## UC-9 — Health monitoring
**Actor:** Platform
**Trigger:** Container Apps probes.

**Main flow**
1. `/healthz` → liveness (process up).
2. `/readyz` → readiness (database reachable).
