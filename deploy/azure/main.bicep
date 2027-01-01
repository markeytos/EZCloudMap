// Everything the EZCloudMap monitor needs, in one resource group. Nothing here is shared with Keytos.

@description('Where to create everything.')
param location string = resourceGroup().location

@description('Ends every name. Letters and digits only. Choose another one to install again after deleting an earlier install, because Azure keeps the name of a deleted key vault for 90 days.')
@minLength(3)
@maxLength(13)
param nameSuffix string = uniqueString(resourceGroup().id)

@description('Gets an email for every alert.')
param alertEmail string

@description('Smaller changes are still shown on the site, but don\'t send an alert.')
@allowed(['Critical', 'High', 'Medium', 'Low'])
param lowestAlertSeverity string = 'Medium'

@description('The client ID of the sign-in app. Leave empty on the first install: nobody can open the site until Grant-EZCloudMapAccess.ps1 has set it.')
param signInClientId string = ''

@description('Who can reach the site: IP addresses or ranges with a comma between them, such as 203.0.113.0/24. Leave empty to allow any address. There is no default, so that an update can\'t open the site by leaving it out.')
param allowedIpRanges string

@description('When to scan: second, minute, hour, day, month, weekday, in UTC. The last-scan alert expects at least one scan every three hours.')
param scanSchedule string = '0 7 * * * *'

@description('For this many days nobody can change or delete a scan, an approval or a baseline.')
@minValue(1)
@maxValue(146000)
param historyDays int = 365

@description('Set to true once you have locked the policy on the history container. Azure refuses to write a locked policy again, which would fail the update.')
param historyPolicyLocked bool = false

@description('How long the log workspace keeps alert lines and access logs. They contain readable names.')
@minValue(30)
@maxValue(730)
param logRetentionDays int = 90

@description('The object ID of the StorageDataScanner identity of Microsoft Defender, if its malware scanning is on. Otherwise every scan of a new record sends an alert.')
param malwareScannerObjectId string = ''

@description('Where app.zip is. Filled in by itself when this template is deployed from a link.')
param _artifactsLocation string = deployment().properties.templateLink.uri

@secure()
param _artifactsLocationSasToken string = ''

@description('Don\'t set this. It keeps the last-scan alert quiet until the first scan can have run.')
param installedAt string = utcNow('yyyy-MM-ddTHH:mm:ssZ')

// Storage names can't hold a hyphen, and a key vault name can't end in one.
var cleanSuffix = toLower(replace(nameSuffix, '-', ''))
var appName = 'ezcloudmap-${cleanSuffix}'
var historyContainerName = 'history'
var packageContainerName = 'package'
var scanQueueName = 'scan-requests'
var scriptUrl = 'https://github.com/markeytos/EZCloudMap/releases/latest/download/Grant-EZCloudMapAccess.ps1'
var isUSGovernment = environment().name == 'AzureUSGovernment'
var signInSettingName = 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'
var ipRanges = filter(split(replace(allowedIpRanges, ' ', ''), ','), range => !empty(range))
var ipRules = [for (range, index) in ipRanges: {
  name: 'Allowed ${index + 1}'
  action: 'Allow'
  priority: 100 + index
  ipAddress: contains(range, '/') ? range : (contains(range, ':') ? '${range}/128' : '${range}/32')
}]
var otherAddresses = empty(ipRanges) ? 'Allow' : 'Deny'
var roleIDs = {
  // The Functions host needs Owner, not Contributor, for its own locks and keys.
  storageBlobDataOwner: 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'
  // Reads and writes records. Unlike Owner, it can't touch the policy that protects them.
  storageBlobDataContributor: 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
  storageQueueDataContributor: '974c5e8b-45b9-4653-ba55-5f855dd0fb88'
  monitoringMetricsPublisher: '3913510d-42f4-4e42-8a64-420c390055eb'
  // Reads the public half, wraps and unwraps. Can't change, export or delete the key.
  keyVaultCryptoServiceEncryptionUser: 'e147488a-f6f5-4113-8e2d-b22465e65bf6'
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${appName}-id'
  location: location
}

// ---------- Storage ----------

var storageSettings = {
  allowSharedKeyAccess: false
  allowBlobPublicAccess: false
  allowCrossTenantReplication: false
  defaultToOAuthAuthentication: true
  minimumTlsVersion: 'TLS1_2'
  supportsHttpsTrafficOnly: true
  encryption: {
    keySource: 'Microsoft.Storage'
    requireInfrastructureEncryption: true
    services: {
      blob: { enabled: true, keyType: 'Account' }
      file: { enabled: true, keyType: 'Account' }
    }
  }
}

// The app's code, and what the Functions host keeps for itself.
resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'ezcm${cleanSuffix}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: storageSettings
}

// The records have their own account, because the host needs more rights on its account than the app
// should have on the records.
resource historyStorage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'ezcmh${cleanSuffix}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: storageSettings
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

resource packageContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: blobService
  name: packageContainerName
}

resource historyBlobService 'Microsoft.Storage/storageAccounts/blobServices@2024-01-01' = {
  parent: historyStorage
  name: 'default'
}

resource historyContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2024-01-01' = {
  parent: historyBlobService
  name: historyContainerName
}

// Left unlocked, because a lock can never be removed. The README says how to lock it.
resource historyPolicy 'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies@2024-01-01' = if (!historyPolicyLocked) {
  parent: historyContainer
  name: 'default'
  properties: {
    immutabilityPeriodSinceCreationInDays: historyDays
    allowProtectedAppendWrites: false
  }
}

resource queueService 'Microsoft.Storage/storageAccounts/queueServices@2024-01-01' = {
  parent: storage
  name: 'default'
}

resource scanQueue 'Microsoft.Storage/storageAccounts/queueServices/queues@2024-01-01' = {
  parent: queueService
  name: scanQueueName
}

// ---------- Encryption key ----------

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'ezcm-${cleanSuffix}'
  location: location
  properties: {
    tenantId: tenant().tenantId
    sku: { family: 'A', name: 'standard' }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
  }
}

// The app encrypts every record with this key before it reaches storage, so a copy of the storage
// account is useless on its own.
resource recordKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'records'
  properties: {
    kty: 'RSA'
    keySize: 3072
    keyOps: ['wrapKey', 'unwrapKey']
    attributes: { enabled: true, exportable: false }
    // New records use the newest version. Older versions never expire, because older records need them.
    rotationPolicy: {
      lifetimeActions: [
        { action: { type: 'rotate' }, trigger: { timeAfterCreate: 'P365D' } }
      ]
    }
  }
}

// ---------- Logs ----------

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${appName}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: logRetentionDays
    features: {
      disableLocalAuth: true
      enableLogAccessUsingOnlyResourcePermissions: true
    }
  }
}

resource insights 'Microsoft.Insights/components@2020-02-02' = {
  name: '${appName}-insights'
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: workspace.id
    SamplingPercentage: 100
    DisableLocalAuth: true
  }
}

resource blobLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: blobService
  name: 'ezcloudmap-access'
  properties: {
    workspaceId: workspace.id
    logs: [
      { category: 'StorageRead', enabled: true }
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
  }
}

resource historyLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: historyBlobService
  name: 'ezcloudmap-access'
  properties: {
    workspaceId: workspace.id
    logs: [
      { category: 'StorageRead', enabled: true }
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
  }
}

resource vaultLogs 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  scope: vault
  name: 'ezcloudmap-access'
  properties: {
    workspaceId: workspace.id
    // Dedicated means the AZKVAuditLogs table, which the key alert searches.
    logAnalyticsDestinationType: 'Dedicated'
    logs: [
      { category: 'AuditEvent', enabled: true }
    ]
  }
}

// ---------- What the app may do inside this resource group ----------

resource blobAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, identity.id, roleIDs.storageBlobDataOwner)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleIDs.storageBlobDataOwner)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource historyAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: historyContainer
  name: guid(historyContainer.id, identity.id, roleIDs.storageBlobDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleIDs.storageBlobDataContributor)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource queueAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: storage
  name: guid(storage.id, identity.id, roleIDs.storageQueueDataContributor)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleIDs.storageQueueDataContributor)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource keyAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: recordKey
  name: guid(recordKey.id, identity.id, roleIDs.keyVaultCryptoServiceEncryptionUser)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleIDs.keyVaultCryptoServiceEncryptionUser)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource logAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: insights
  name: guid(insights.id, identity.id, roleIDs.monitoringMetricsPublisher)
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleIDs.monitoringMetricsPublisher)
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

// ---------- The app ----------

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${appName}-plan'
  location: location
  kind: 'functionapp'
  sku: { tier: 'FlexConsumption', name: 'FC1' }
  properties: { reserved: true }
}

resource app 'Microsoft.Web/sites@2024-04-01' = {
  name: appName
  location: location
  kind: 'functionapp,linux'
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  dependsOn: [blobAccess, historyAccess, queueAccess, keyAccess, logAccess, historyPolicy, scanQueue]
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    functionAppConfig: {
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${packageContainer.name}'
          authentication: {
            type: 'UserAssignedIdentity'
            userAssignedIdentityResourceId: identity.id
          }
        }
      }
      scaleAndConcurrency: { maximumInstanceCount: 40, instanceMemoryMB: 2048 }
      runtime: { name: 'dotnet-isolated', version: '10.0' }
    }
    siteConfig: {
      minTlsVersion: '1.2'
      ipSecurityRestrictions: ipRules
      ipSecurityRestrictionsDefaultAction: otherAddresses
      // The same for the address that code is published to.
      scmIpSecurityRestrictions: ipRules
      scmIpSecurityRestrictionsDefaultAction: otherAddresses
      scmIpSecurityRestrictionsUseMain: false
      appSettings: [
        { name: 'AzureWebJobsStorage__accountName', value: storage.name }
        { name: 'AzureWebJobsStorage__credential', value: 'managedidentity' }
        { name: 'AzureWebJobsStorage__clientId', value: identity.properties.clientId }
        { name: 'AzureWebJobsDisableHomepage', value: 'true' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
        { name: 'APPLICATIONINSIGHTS_AUTHENTICATION_STRING', value: 'ClientId=${identity.properties.clientId};Authorization=AAD' }
        { name: 'HistoryStorageAccountName', value: historyStorage.name }
        { name: 'IdentityClientId', value: identity.properties.clientId }
        { name: 'StorageSuffix', value: environment().suffixes.storage }
        { name: 'AzureCloud', value: isUSGovernment ? 'usgov' : 'public' }
        { name: 'ScanSchedule', value: scanSchedule }
        { name: 'EncryptionKeyUrl', value: recordKey.properties.keyUri }
        // Lets the sign-in app trust this identity, so there is no client secret to store or renew.
        { name: signInSettingName, value: identity.properties.clientId }
      ]
    }
  }
}

// No publishing with a user name and password. Azure allows it unless told otherwise.
resource noPasswordPublishing 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: app
  name: 'scm'
  properties: { allow: false }
}

resource noPasswordFtp 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: app
  name: 'ftp'
  properties: { allow: false }
}

resource appPackage 'Microsoft.Web/sites/extensions@2022-09-01' = {
  parent: app
  name: 'onedeploy'
  dependsOn: [noPasswordPublishing, noPasswordFtp]
  #disable-next-line BCP187
  properties: {
    packageUri: uri(_artifactsLocation, 'app.zip${_artifactsLocationSasToken}')
    remoteBuild: false
  }
}

resource signIn 'Microsoft.Web/sites/config@2024-04-01' = {
  parent: app
  name: 'authsettingsV2'
  dependsOn: [appPackage]
  properties: {
    platform: { enabled: true }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: empty(signInClientId) ? 'Return401' : 'RedirectToLoginPage'
      redirectToProvider: empty(signInClientId) ? null : 'azureactivedirectory'
    }
    identityProviders: empty(signInClientId) ? {} : {
      azureActiveDirectory: {
        enabled: true
        registration: {
          openIdIssuer: '${environment().authentication.loginEndpoint}${tenant().tenantId}/v2.0'
          clientId: signInClientId
          clientSecretSettingName: signInSettingName
        }
        validation: { allowedAudiences: [signInClientId] }
      }
    }
    // Roles are only read at sign-in, so this is how long someone keeps the access you took away. The
    // refresh hours would let an old session go on for three more days. Grant-EZCloudMapAccess.ps1
    // writes the same values.
    login: {
      cookieExpiration: { convention: 'FixedTime', timeToExpiration: '01:00:00' }
      tokenStore: { enabled: false, tokenRefreshExtensionHours: 0 }
    }
  }
}

module alerts 'alerts.bicep' = {
  name: 'ezcloudmap-alerts'
  // Last, so that the roles and settings this template writes don't set off its own alerts.
  dependsOn: [blobAccess, historyAccess, queueAccess, keyAccess, logAccess, historyPolicy, blobLogs, historyLogs, vaultLogs, signIn]
  params: {
    location: location
    appName: appName
    alertEmail: alertEmail
    lowestAlertSeverity: lowestAlertSeverity
    workspaceID: workspace.id
    appObjectID: identity.properties.principalId
    malwareScannerObjectID: malwareScannerObjectId
    historyPath: '${historyStorage.name}/${historyContainerName}'
    packagePath: '${storage.name}/${packageContainerName}'
    installedAt: installedAt
  }
}

output siteUrl string = 'https://${app.properties.defaultHostName}'
output appName string = app.name
output identityObjectId string = identity.properties.principalId
output accessScript string = scriptUrl
output nextStep string = './Grant-EZCloudMapAccess.ps1 -SubscriptionId ${subscription().subscriptionId} -ResourceGroup ${resourceGroup().name} -AppName ${app.name}'
