# Infrastructure as Code (Bicep)

`main.bicep` deploys the full CVE Checker stack into an existing resource group:

| Resource | Purpose |
|---|---|
| Log Analytics workspace | Container logs / metrics |
| Azure Container Registry | Stores the app image |
| PostgreSQL Flexible Server + DB | Application database |
| Key Vault + secrets | `database-url` and `aad-client-secret`, referenced by the app/job via managed identity |
| User-assigned managed identity | ACR pull + Key Vault read (no stored creds) |
| Container Apps Environment | Hosting |
| Container App | Web UI + API, Entra ID Easy Auth |
| Container Apps Job | Hourly ingestion (`0 * * * *`) |

## Validate

```bash
az bicep build --file bicep/main.bicep
```

## Deploy

```bash
az group create -n rg-cvechecker -l canadacentral

az deployment group create \
  -g rg-cvechecker \
  -f bicep/main.bicep \
  -p prefix=cvechecker \
     image=<acr>.azurecr.io/cve-checker:0.1.2 \
     pgAdminPassword='<strong-password>' \
     aadClientId='<entra-app-client-id>' \
     aadTenantId='<tenant-id>' \
     aadClientSecret='<entra-app-secret>'
```

## Secrets

The Container App and Job reference their secrets from **Key Vault** using the
user-assigned managed identity, so no secret values appear in the app
configuration:

| Secret | Stored in | Referenced by |
|---|---|---|
| `database-url` | Key Vault | Container App + Job (`CVECHK_DATABASE_URL`) |
| `aad-client-secret` | Key Vault | Easy Auth (`clientSecretSettingName`) |

RBAC: the deploying principal needs **Key Vault Secrets Officer** on the vault to
create the secrets; the managed identity is granted **Key Vault Secrets User** to
read them. To rotate a secret, update its value in Key Vault — the Container App
picks it up on the next revision/restart, with no template change.

## Post-deploy

1. Push the image to the ACR (see `docs/install.md`).
2. Run database migrations once (locally or via a one-off job):
   ```bash
   CVECHK_DATABASE_URL="postgresql+psycopg://...@<pgHost>:5432/cvechecker?sslmode=require" \
     alembic upgrade head
   ```
3. Assign users/groups to the **Admin** and **Viewer** app roles on the Entra
   app registration.

## Production hardening notes

* Replace the `AllowAzureServices` firewall rule with a **private endpoint /
  VNet-integrated** PostgreSQL server.
* Tighten the Key Vault `networkAcls` (`defaultAction: 'Deny'`) once a private
  endpoint is in place; secrets are already Key Vault references via managed
  identity (see above).
* Enable **ACR geo-replication / content trust** and image signing as needed.
