# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems. Instead, contact the
maintainers directly (see the repository owner) with:

* a description of the issue and its impact,
* steps to reproduce,
* any suggested remediation.

You should receive an acknowledgement within a few business days.

## Supported versions

The `main` branch is the only supported line at this time.

## Security controls

The application is designed around the controls below. The full threat model and
OWASP ASVS mapping is in [`docs/security.md`](docs/security.md).

| Area | Control |
|---|---|
| Authentication | Entra ID via Azure Container Apps "Easy Auth" |
| Authorization | `Admin` / `Viewer` app roles enforced on every endpoint |
| Input validation | Pydantic models; strict CSV validation (size, rows, columns) |
| SSRF | Upstream host allowlist; HTTPS only; response size cap |
| XSS | Advisory HTML stored as plain text and rendered with Jinja autoescape; `bleach` allowlist available for raw HTML |
| Injection | SQLAlchemy ORM / parameterized queries only |
| Secrets | Key Vault + managed identity; no secrets in the image |
| Transport | HTTPS-only ingress; HSTS; strict security headers |
| Container | Non-root user, minimal base image, read-only-friendly |
| Supply chain | `pip-audit`, `bandit`, `ruff`, Trivy image scan in CI |
| Auditing | Security-relevant actions recorded in `audit_log` |

## Deployment trust model

The app trusts the `X-MS-CLIENT-PRINCIPAL` header, which Azure Container Apps
"Easy Auth" injects. This is safe **only** when the app is reached exclusively
through Easy Auth ingress — which strips any client-supplied copy — and the
container is never exposed directly (no public IP, no raw `docker run -p`, no
bypass proxy). Development auth is **off by default**; when enabled it grants a
fixed Admin principal and must only be used on a host untrusted users cannot
reach.

## Secret handling

* Never commit secrets. `.env` is git-ignored; only `.env.example` is tracked.
* In Azure, provide the database URL and Entra client secret through
  **Key Vault** and reference them via managed identity.
* Rotate the Entra client secret and the PostgreSQL password periodically.
