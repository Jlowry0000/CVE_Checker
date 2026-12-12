# Security Documentation

This document covers the threat model, implemented controls, and their mapping to
OWASP ASVS and the OWASP Top 10.

## 1. Assets

| Asset | Sensitivity |
|---|---|
| Software inventory (MS list) | Internal — reveals the estate |
| CVE findings | Internal — risk posture |
| Database credentials | Secret |
| Entra client secret | Secret |
| Audit log | Internal — integrity matters |

## 2. Trust boundaries

1. **User ↔ App** — across the internet; mediated by ACA ingress + Easy Auth.
2. **App ↔ Cyber Centre** — outbound HTTPS to a fixed, allowlisted host.
3. **App ↔ PostgreSQL** — private/VNet in production; TLS required.
4. **App ↔ Key Vault** — managed identity only.

## 3. STRIDE threat model

| Threat | Vector | Control |
|---|---|---|
| **Spoofing** | Forged identity | Entra ID / Easy Auth. The app trusts `X-MS-CLIENT-PRINCIPAL` **only** because Easy Auth strips any client-supplied copy — the container must never be exposed directly (see §4, Trust model) |
| **Spoofing** | Forged role claims | Roles read from platform-injected claims; dev auth is **off by default** and ignored in production |
| **Tampering** | SQL injection | SQLAlchemy ORM / parameterized queries only |
| **Tampering** | Uploaded CSV abuse | Strict validation: UTF-8, size cap, row cap, required column, per-row checks |
| **Repudiation** | Denied admin actions | `audit_log` records actor, action, target, IP |
| **Information disclosure** | Secret leakage | Key Vault + managed identity; `.env` git-ignored; no secrets logged |
| **Information disclosure** | Cross-site scripting | Advisory HTML is converted to plain text and rendered with Jinja autoescape; strict CSP; a `bleach` allowlist (`sanitize_html`) is available for any raw-HTML rendering |
| **Information disclosure** | SSRF | Upstream host allowlist (`www.cyber.gc.ca`), HTTPS only, response size cap |
| **Information disclosure** | SSRF via inventory URL | HTTPS only; host allowlist (required in production); non-public/loopback/reserved addresses blocked; redirects not followed; size cap. **Residual risk:** DNS-rebinding TOCTOU (validate-then-connect) — mitigate with a non-empty allowlist or IP-pinned egress |
| **Denial of service** | Huge upstream payload | `CVECHK_HTTP_MAX_RESPONSE_BYTES` cap |
| **Denial of service** | Oversized uploads | `CVECHK_UPLOAD_MAX_BYTES` / `_MAX_ROWS`, and `CVECHK_MAX_REQUEST_BYTES` enforced before parsing (413) |
| **Elevation of privilege** | Missing authz check | Role dependencies on every endpoint; 401/403 |
| **Elevation of privilege** | Container escape | Non-root user, minimal base image |

## 4. Authentication & authorization

- **Authentication:** Entra ID via Container Apps Easy Auth. Unauthenticated
  users are redirected to login.
- **Principal:** Easy Auth injects a base64 JSON principal in
  `X-MS-CLIENT-PRINCIPAL`. The app decodes it and extracts role claims
  (`roles` / the Microsoft role claim URI).
- **Authorization:** every endpoint depends on `require_admin` or
  `require_viewer`. Admin implies Viewer.
- **Dev auth:** `CVECHK_DEV_AUTH_ENABLED` is **`false` by default** and is
  additionally ignored when `CVECHK_ENVIRONMENT=production`. Enable it only for
  local development on a host that untrusted users cannot reach.

### Trust model (important)

The application cannot itself verify that `X-MS-CLIENT-PRINCIPAL` came from the
platform — it decodes whatever it receives. This is safe **only** when:

- the app is reached exclusively through ACA Easy Auth ingress, which strips any
  client-supplied copy of the header, and
- the container/port is never exposed directly (no public IP, no raw
  `docker run -p`, no bypass proxy).

Do not run the image reachable by untrusted users without Easy Auth in front.

## 5. Data protection

- Transport: HTTPS-only ingress, `Strict-Transport-Security`.
- At rest: rely on Azure PostgreSQL and Key Vault encryption.
- Input: advisory HTML from the feed is reduced to plain text before storage and
  rendered through Jinja autoescaping; a `bleach` allowlist
  (`app.security.sanitize_html`) is available for any template that renders raw
  HTML.
- Secrets: never in the image. In Azure, the Container App and Job secrets
  (`database-url`, `aad-client-secret`) are **Key Vault references** read via the
  managed identity; nothing sensitive is stored in the app configuration.

## 6. Security headers

Set by middleware on every response:

```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: geolocation=(), microphone=(), camera=()
Content-Security-Policy: default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

## 7. OWASP Top 10 (2021) mapping

| Risk | Mitigation |
|---|---|
| A01 Broken Access Control | Role dependencies on all endpoints; `/admin` gated; tested 403 paths |
| A02 Cryptographic Failures | HTTPS-only, HSTS, managed secrets; no custom crypto |
| A03 Injection | ORM/parameterized SQL; plain-text storage + Jinja autoescape; validated CSV |
| A04 Insecure Design | Threat model, least privilege, single active inventory, audit |
| A05 Security Misconfiguration | Secure defaults (dev auth off by default), security headers, API docs disabled in production |
| A06 Vulnerable Components | `pip-audit`, Trivy image scan in CI (Dependabot recommended, not yet configured) |
| A07 Identification/Auth Failures | Entra ID, no local passwords, role claims |
| A08 Software/Data Integrity | Signed/immutable images (recommended), pinned base image |
| A09 Logging/Monitoring Failures | Structured logs, `refresh_run` history, `audit_log` |
| A10 SSRF | Upstream host allowlist + HTTPS-only + size cap; inventory-URL imports also validate scheme/allowlist and block non-public addresses |

## 8. OWASP ASVS 4.0 coverage (selected)

| ASVS | Requirement | Where |
|---|---|---|
| V1.1 | Secure SDLC | CI gates (`ruff`, `bandit`, `pip-audit`, Trivy) |
| V2.1 | Passwords | N/A (delegated to Entra ID) |
| V3.2 | Session binding | Easy Auth token store |
| V4.1 | Access control | `require_admin` / `require_viewer` |
| V5.1 | Input validation | Pydantic + CSV validator |
| V5.3 | Output encoding | Plain-text storage + Jinja autoescape (bleach allowlist available) |
| V5.5 | Deserialization | `json` only; no pickle |
| V7.1 | Logging | `audit_log`, structured logs |
| V8.2 | Data classification | CONOPS §assets |
| V9.1 | Communications | HTTPS-only ingress, TLS to DB |
| V10.3 | Malicious code | No dynamic code execution |
| V13.1 | API protection | Role checks per route, OpenAPI |
| V14.2 | Dependency mgmt | `pip-audit`, Trivy (Dependabot recommended) |

## 9. Vulnerability management

- **CI:** lint, `bandit` SAST, `pip-audit` SCA, Trivy image scan (fail on
  HIGH/CRITICAL).
- **Runtime:** keep the base image patched; rebuild regularly.
- **Process:** triage findings by severity; see `SECURITY.md` for disclosure.

## 10. Logging & monitoring

- Structured logs stream to Log Analytics.
- `refresh_run` captures ingestion outcomes.
- `audit_log` captures `refresh.manual`, `inventory.upload`, `inventory.import_url`,
  `inventory.activate`, `inventory.delete`, `findings.run`.
- Recommended alerts: ingestion failures, readiness failures, 401/403 spikes.

## 11. Residual risks

- **Name-based matching** may miss or over-flag matches (mitigated by
  `needs_review`).
- **Heuristic enrichment** may miss fields not stated in the advisory.
- **`AllowAzureServices` DB firewall** is permissive; use private networking for
  production.
- **Inline secrets in the Bicep sample** should be moved to Key Vault references.
