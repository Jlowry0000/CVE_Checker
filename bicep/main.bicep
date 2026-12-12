// Azure Container Apps deployment for CVE Checker.
//
// Deploys:
//   * Log Analytics workspace
//   * Azure Container Registry (ACR)
//   * PostgreSQL Flexible Server + database
//   * Key Vault
//   * User-assigned managed identity (ACR pull + Key Vault read)
//   * Container Apps Environment
//   * Container App (web/API) with Entra ID "Easy Auth"
//   * Container Apps Job (hourly ingestion, cron)
//
// Validate with:  az bicep build --file bicep/main.bicep
// Deploy with:    az deployment group create -g <rg> -f bicep/main.bicep -p <params>

targetScope = 'resourceGroup'

@description('Short name prefix for all resources (lowercase, no spaces).')
param prefix string = 'cvechecker'

@description('Azure region for all resources.')
param location string = resourceGroup().location

@description('Container image to deploy, e.g. myacr.azurecr.io/cve-checker:1.0.0')
param image string

@description('PostgreSQL administrator login name.')
param pgAdminLogin string = 'cveadmin'

@secure()
@description('PostgreSQL administrator password (16+ chars).')
param pgAdminPassword string

@description('Entra ID application (client) ID used for Easy Auth.')
param aadClientId string

@description('Entra ID tenant ID.')
param aadTenantId string

@secure()
@description('Entra ID client secret used by Easy Auth.')
param aadClientSecret string

@description('Cron expression for the ingestion job (UTC).')
param ingestCron string = '0 * * * *'

var suffix = take(uniqueString(resourceGroup().id), 6)
var acrName = toLower('${prefix}acr${suffix}')
var pgServerName = toLower('${prefix}-pg-${suffix}')
var kvName = toLower('${prefix}-kv-${suffix}')
var logName = '${prefix}-logs'
var envName = '${prefix}-env'
var appName = '${prefix}-app'
var jobName = '${prefix}-ingest'
var identityName = '${prefix}-id'
var pgDatabase = 'cvechecker'
var pgHost = '${pgServerName}.postgres.database.azure.com'
var databaseUrl = 'postgresql+psycopg://${pgAdminLogin}:${pgAdminPassword}@${pgHost}:5432/${pgDatabase}?sslmode=require'

// --- Monitoring ------------------------------------------------------------
resource logs 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: logName
  location: location
  properties: {
    retentionInDays: 30
  }
}

// --- Container registry ----------------------------------------------------
resource acr 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' = {
  name: acrName
  location: location
  sku: {
    name: 'Basic'
  }
  properties: {
    adminUserEnabled: false
  }
}

// --- Managed identity ------------------------------------------------------
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: identityName
  location: location
}

// --- PostgreSQL Flexible Server -------------------------------------------
resource pg 'Microsoft.DBforPostgreSQL/flexibleServers@2023-12-01-preview' = {
  name: pgServerName
  location: location
  sku: {
    name: 'Standard_B1ms'
    tier: 'Burstable'
  }
  properties: {
    version: '16'
    administratorLogin: pgAdminLogin
    administratorLoginPassword: pgAdminPassword
    storage: {
      storageSizeGB: 32
    }
    backup: {
      backupRetentionDays: 7
      geoRedundantBackup: 'Disabled'
    }
    highAvailability: {
      mode: 'Disabled'
    }
  }
}

resource pgDatabaseRes 'Microsoft.DBforPostgreSQL/flexibleServers/databases@2023-12-01-preview' = {
  parent: pg
  name: pgDatabase
  properties: {
    charset: 'UTF8'
    collation: 'en_US.utf8'
  }
}

// NOTE: allows other Azure services to reach the server. For production,
// prefer a private endpoint / VNet integration and remove this rule.
resource pgFirewall 'Microsoft.DBforPostgreSQL/flexibleServers/firewallRules@2023-12-01-preview' = {
  parent: pg
  name: 'AllowAzureServices'
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '0.0.0.0'
  }
}

// --- Key Vault -------------------------------------------------------------
resource kv 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: kvName
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: aadTenantId
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    networkAcls: {
      defaultAction: 'Allow'
      bypass: 'AzureServices'
    }
  }
}

// --- Key Vault secrets -----------------------------------------------------
// Secrets are stored in Key Vault and referenced by the Container App and Job
// via their user-assigned managed identity, which holds the "Key Vault Secrets
// User" role on this vault.
resource kvSecretDatabaseUrl 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'database-url'
  properties: {
    value: databaseUrl
  }
}

resource kvSecretAadClientSecret 'Microsoft.KeyVault/vaults/secrets@2023-07-01' = {
  parent: kv
  name: 'aad-client-secret'
  properties: {
    value: aadClientSecret
  }
}

// --- Role assignments ------------------------------------------------------
// AcrPull for the managed identity.
resource acrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, identity.id, 'acrpull')
  scope: acr
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// Key Vault Secrets User for the managed identity.
resource kvSecretsUser 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(kv.id, identity.id, 'kvsecrets')
  scope: kv
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// --- Container Apps environment -------------------------------------------
resource env 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: envName
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logs.properties.customerId
        sharedKey: logs.listKeys().primarySharedKey
      }
    }
  }
}

// --- Container App (web + API) --------------------------------------------
resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: appName
  location: location
  dependsOn: [
    kvSecretDatabaseUrl
    kvSecretAadClientSecret
    kvSecretsUser
  ]
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: env.id
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 8000
        transport: 'http'
        allowInsecure: false
      }
      registries: [
        {
          server: acr.properties.loginServer
          identity: identity.id
        }
      ]
      secrets: [
        {
          name: 'database-url'
          keyVaultUrl: '${kv.properties.vaultUri}secrets/database-url'
          identity: identity.id
        }
        {
          name: 'aad-client-secret'
          keyVaultUrl: '${kv.properties.vaultUri}secrets/aad-client-secret'
          identity: identity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'app'
          image: image
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'CVECHK_ENVIRONMENT'
              value: 'production'
            }
            {
              name: 'CVECHK_AUTO_CREATE_SCHEMA'
              value: 'false'
            }
            {
              name: 'CVECHK_DEV_AUTH_ENABLED'
              value: 'false'
            }
            {
              name: 'CVECHK_DATABASE_URL'
              secretRef: 'database-url'
            }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/healthz'
                port: 8000
              }
              initialDelaySeconds: 5
              periodSeconds: 30
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/readyz'
                port: 8000
              }
              initialDelaySeconds: 5
              periodSeconds: 10
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 3
      }
    }
  }
}

// --- Easy Auth (Entra ID) --------------------------------------------------
resource authConfig 'Microsoft.App/containerApps/authConfigs@2024-03-01' = {
  parent: app
  name: 'current'
  properties: {
    platform: {
      enabled: true
    }
    globalValidation: {
      unauthenticatedClientAction: 'RedirectToLoginPage'
    }
    identityProviders: {
      azureActiveDirectory: {
        enabled: true
        registration: {
          clientId: aadClientId
          clientSecretSettingName: 'aad-client-secret'
          openIdIssuer: '${environment().authentication.loginEndpoint}${aadTenantId}/v2.0'
        }
      }
    }
    login: {
      tokenStore: {
        enabled: true
      }
    }
  }
}

// --- Ingestion job (hourly cron) ------------------------------------------
resource job 'Microsoft.App/jobs@2024-03-01' = {
  name: jobName
  location: location
  dependsOn: [
    kvSecretDatabaseUrl
    kvSecretsUser
  ]
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    environmentId: env.id
    configuration: {
      triggerType: 'Schedule'
      scheduleTriggerConfig: {
        cronExpression: ingestCron
        parallelism: 1
        replicaCompletionCount: 1
      }
      replicaRetryLimit: 1
      replicaTimeout: 1800
      registries: [
        {
          server: acr.properties.loginServer
          identity: identity.id
        }
      ]
      secrets: [
        {
          name: 'database-url'
          keyVaultUrl: '${kv.properties.vaultUri}secrets/database-url'
          identity: identity.id
        }
      ]
    }
    template: {
      containers: [
        {
          name: 'ingest'
          image: image
          command: [
            'python'
            '-m'
            'app.jobs.run_ingest'
          ]
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
          env: [
            {
              name: 'CVECHK_ENVIRONMENT'
              value: 'production'
            }
            {
              name: 'CVECHK_AUTO_CREATE_SCHEMA'
              value: 'false'
            }
            {
              name: 'CVECHK_DATABASE_URL'
              secretRef: 'database-url'
            }
          ]
        }
      ]
    }
  }
}

// --- Outputs ---------------------------------------------------------------
output appFqdn string = app.properties.configuration.ingress.fqdn
output acrLoginServer string = acr.properties.loginServer
output postgresHost string = pgHost
output keyVaultName string = kv.name
output containerAppName string = app.name
output jobName string = job.name
