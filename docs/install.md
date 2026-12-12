# Installation Guide

## 1. Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Python | 3.11+ | 3.12 recommended |
| uv (or pip) | latest | dependency management |
| Docker | 24+ | for containers |
| Azure CLI | 2.60+ | deployment (`az`) |
| An Entra ID tenant | — | for production auth |

## 2. Local development (SQLite, no external services)

```bash
git clone <repo> cve-checker && cd cve-checker
uv venv .venv --python 3.12
uv pip install -r requirements-dev.txt

# Dev auth lets you act as an Admin without Entra ID.
export CVECHK_DEV_AUTH_ENABLED=true

.venv/bin/python -m uvicorn app.main:app --reload --port 8000
```

Open <http://localhost:8000>. Tables are created automatically
(`CVECHK_AUTO_CREATE_SCHEMA=true`). Verify:

```bash
curl -s localhost:8000/healthz      # {"status":"ok"}
curl -s localhost:8000/api/me       # your dev principal + roles
```

Trigger ingestion immediately:

```bash
curl -s -X POST localhost:8000/api/refresh | jq
```

## 3. Local development (PostgreSQL via Docker Compose)

```bash
docker compose up --build
```

The app is on <http://localhost:8000>, PostgreSQL on `localhost:5432`
(user/pass/db: `cvechecker`).

## 4. Run the test suite

```bash
.venv/bin/python -m pytest        # the test suite
make lint                          # ruff
make security                      # bandit + pip-audit
```

## 5. Database migrations (production)

The app can auto-create tables in dev, but **production uses Alembic**:

```bash
export CVECHK_DATABASE_URL="postgresql+psycopg://user:pass@host:5432/cvechecker?sslmode=require"
.venv/bin/python -m alembic upgrade head
```

Set `CVECHK_AUTO_CREATE_SCHEMA=false` in production.

## 6. Build and run the container

```bash
docker build -t cve-checker:local .

docker run --rm -p 8000:8000 \
  -e CVECHK_DATABASE_URL="sqlite+pysqlite:////tmp/cve.db" \
  -e CVECHK_DEV_AUTH_ENABLED=true \
  cve-checker:local
```

## 7. Azure deployment

### 7.1 Entra ID app registration

1. **Entra ID → App registrations → New registration.** Name it e.g.
   `cve-checker`. Set the redirect URI later (step 7.3).
2. **App roles** → create two roles:
   - Display name `Admin`, value **`Admin`**, allowed member types: Users/Groups.
   - Display name `Viewer`, value **`Viewer`**.
3. **Certificates & secrets → New client secret.** Copy the value.
4. Note the **Application (client) ID** and **Directory (tenant) ID**.

### 7.2 Push the image to ACR

```bash
az group create -n rg-cvechecker -l canadacentral
az acr create -g rg-cvechecker -n cvecheckeracrXXXX --sku Basic
az acr build -r cvecheckeracrXXXX -t cve-checker:0.1.2 .
```

### 7.3 Deploy infrastructure

```bash
az deployment group create -g rg-cvechecker \
  -f bicep/main.bicep \
  -p prefix=cvechecker \
     image=cvecheckeracrXXXX.azurecr.io/cve-checker:0.1.2 \
     pgAdminPassword='<strong-password>' \
     aadClientId='<client-id>' \
     aadTenantId='<tenant-id>' \
     aadClientSecret='<client-secret>'
```

Note the `appFqdn` output. Add `https://<appFqdn>/.auth/login/aad/callback` as a
**Redirect URI** (Web) on the app registration.

The deployment stores `database-url` and `aad-client-secret` in **Key Vault**, and
the Container App/Job read them through the managed identity. The principal
running the deployment therefore needs the **Key Vault Secrets Officer** role on
the vault to create the secrets.

### 7.4 Run migrations against Azure PostgreSQL

```bash
export CVECHK_DATABASE_URL="postgresql+psycopg://cveadmin:<password>@<pgHost>:5432/cvechecker?sslmode=require"
.venv/bin/python -m alembic upgrade head
```

### 7.5 Assign users to roles

In **Entra ID → Enterprise applications → cve-checker → Users and groups**,
assign people/groups to the **Admin** or **Viewer** role.

### 7.6 Verify

```bash
curl -s https://<appFqdn>/healthz
# Browsing to https://<appFqdn>/ should redirect to Entra ID login.
```

## 8. Post-install checks

- [ ] `/healthz` and `/readyz` return 200.
- [ ] Login redirects to Entra ID and returns to the app.
- [ ] A Viewer cannot see `/admin` (403).
- [ ] An Admin can refresh, upload a CSV, and run matching.
- [ ] The ingestion job appears in **Container Apps → Jobs → Execution history**.

## 9. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `readyz` 503 | DB unreachable / bad URL | Check `CVECHK_DATABASE_URL`, firewall, credentials |
| UI pages **503** (`Database error`) while health OK | Database schema is behind the code | Run `alembic upgrade head` (see below for a pre-Alembic database) |
| Login loop | Redirect URI mismatch | Add the ACA callback URL to the app registration |
| 403 on `/admin` | Missing `Admin` role | Assign the app role to the user |
| No CVEs after refresh | Upstream error | Check `refresh_run.error` and Log Analytics |
| Upload rejected | CSV invalid | Ensure UTF-8 and a `product` column |

### Upgrading an existing database

If the database was created by an older version (before Alembic was tracking
it), a plain `alembic upgrade head` will try to recreate existing tables. Stamp
it at the revision it matches, then upgrade:

```bash
# A database created by v0.1.0 matches the initial migration:
alembic stamp 8b091b837d69
alembic upgrade head
```

Always back up first: `cp cve_checker.db cve_checker.db.bak`.

The app logs a warning at startup if it detects a schema mismatch, and returns a
clear 503 (rather than a bare 500) if a request hits a stale schema.
