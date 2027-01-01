// Every alert of one install. The quoted log lines are constants in MonitorManager.cs. Change both together.

param location string
param appName string
param alertEmail string
param lowestAlertSeverity string
param workspaceID string
param appObjectID string
param malwareScannerObjectID string

@description('Account and container, without a slash in front, because Azure doesn\'t say if the log has one.')
param historyPath string
param packagePath string
param installedAt string

var severities = ['Critical', 'High', 'Medium', 'Low']
var alertSeverities = take(severities, indexOf(severities, lowestAlertSeverity) + 1)

// Logs can arrive late, so each search looks at when a line arrived, not at when it was written.
// Two minutes of overlap means a line may be reported twice, but never skipped.
var arrivedInLast15Minutes = 'where ingestion_time() > ago(17m)'
var arrivedInLast5Minutes = 'where ingestion_time() > ago(7m)'

resource people 'Microsoft.Insights/actionGroups@2023-01-01' = {
  name: '${appName}-alerts'
  location: 'global'
  properties: {
    groupShortName: 'EZCloudMap'
    enabled: true
    emailReceivers: [
      { name: 'Email', emailAddress: alertEmail, useCommonAlertSchema: true }
    ]
  }
}

// Defender reads each new record and then tags it. Anything else that identity does is reported.
var exceptMalwareScanner = empty(malwareScannerObjectID) ? '' : ' | where not(RequesterObjectId =~ "${malwareScannerObjectID}" and OperationName in ("GetBlob", "GetBlobProperties", "GetBlobTags", "SetBlobTags"))'

var logAlerts = [
  {
    name: 'change'
    title: 'EZCloudMap: something changed in your cloud'
    description: 'A role, app, network rule, log setting or Sentinel rule no longer matches the baseline you approved. Open the Changes page to see it.'
    severity: 1
    frequency: 'PT15M'
    query: 'AppTraces | ${arrivedInLast15Minutes} | where Message startswith "EZCloudMap change" | where tostring(split(Message, ". ")[1]) in ("${join(alertSeverities, '", "')}") | project TimeGenerated, Detail = substring(Message, 0, 500)'
  }
  {
    name: 'lost-view'
    title: 'EZCloudMap: part of your cloud can no longer be scanned'
    description: 'EZCloudMap can\'t see part of your tenant, so changes there raise no alert. Either it never had access, or someone took a permission away.'
    severity: 1
    frequency: 'PT15M'
    query: 'AppTraces | ${arrivedInLast15Minutes} | where Message startswith "EZCloudMap lost view" | project TimeGenerated, Detail = substring(Message, 0, 500)'
  }
  {
    name: 'storage-role'
    title: 'EZCloudMap: someone can read this app\'s storage'
    description: 'The last scan found someone who can read this app\'s own storage. The text says if they can use the encryption key too.'
    severity: 1
    frequency: 'PT15M'
    query: 'AppTraces | ${arrivedInLast15Minutes} | where Message startswith "EZCloudMap storage access" | project TimeGenerated, Detail = substring(Message, 0, 500)'
  }
  {
    name: 'portal-access'
    title: 'EZCloudMap: access to this site changed'
    description: 'The last scan found that someone was given a role on the EZCloudMap site, or that people without a role can sign in to it.'
    severity: 1
    frequency: 'PT15M'
    query: 'AppTraces | ${arrivedInLast15Minutes} | where Message startswith "EZCloudMap portal access" | project TimeGenerated, Detail = substring(Message, 0, 500)'
  }
  {
    name: 'storage-read'
    title: 'EZCloudMap: someone opened this app\'s storage directly'
    description: 'Somebody other than the app itself listed, read or wrote records in the history container, or replaced the code the app runs.'
    severity: 1
    frequency: 'PT5M'
    // Opening the container\'s own settings in the portal is not reading a record. The app never uses a
    // shared link, so a link signed by the app\'s identity counts as someone else.
    query: 'StorageBlobLogs | ${arrivedInLast5Minutes} | where ObjectKey contains "${historyPath}" or (ObjectKey contains "${packagePath}" and Category != "StorageRead") | where OperationName !startswith "GetContainer" and toint(StatusCode) < 400 | where not(AuthenticationType =~ "OAuth" and RequesterObjectId =~ "${appObjectID}")${exceptMalwareScanner} | project TimeGenerated, Detail = strcat(OperationName, " with ", AuthenticationType, " by ", iff(isempty(RequesterUpn), iff(isempty(RequesterObjectId), "an unnamed caller", RequesterObjectId), RequesterUpn), " from ", replace_regex(CallerIpAddress, @":\\d+$", ""))'
  }
  {
    name: 'key-use'
    title: 'EZCloudMap: someone else used or replaced this app\'s encryption key'
    description: 'Somebody other than the app itself used, tried to use, or backed up the key that protects the stored records, or added a new version of it. Whoever brings their own version can read every record stored after that. The install itself may set this off once.'
    severity: 1
    frequency: 'PT5M'
    // 401 means the vault didn\'t accept any identity. Every client starts with one to learn where to sign
    // in. Someone who is signed in but has no right to the key gets 403. Azure\'s own yearly rotation is
    // logged as KeyRotateIfDue, which is left out on purpose.
    query: 'AZKVAuditLogs | ${arrivedInLast5Minutes} | where OperationName in ("KeyWrap", "KeyUnwrap", "KeyEncrypt", "KeyDecrypt", "KeySign", "KeyVerify", "KeyBackup", "KeyRelease", "KeyCreate", "KeyImport", "KeyRestore", "KeyRotate", "KeyUpdate") | where tostring(HttpStatusCode) != "401" | where tostring(Identity) !contains "${appObjectID}" | project TimeGenerated, Detail = strcat(OperationName, " by ", substring(tostring(Identity), 0, 300), " from ", CallerIpAddress, ", answered ", HttpStatusCode)'
  }
]

resource logAlertRules 'Microsoft.Insights/scheduledQueryRules@2022-06-15' = [for logAlert in logAlerts: {
  name: '${appName}-${logAlert.name}'
  location: location
  kind: 'LogAlert'
  properties: {
    displayName: logAlert.title
    description: logAlert.description
    severity: logAlert.severity
    enabled: true
    scopes: [workspaceID]
    evaluationFrequency: logAlert.frequency
    windowSize: 'PT1H'
    autoMitigate: false
    // A new workspace doesn\'t know its tables for the first minutes, which would fail the install.
    skipQueryValidation: true
    criteria: {
      allOf: [
        {
          query: logAlert.query
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          // One alert per line, with the line in the email.
          dimensions: [{ name: 'Detail', operator: 'Include', values: ['*'] }]
          failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
        }
      ]
    }
    actions: { actionGroups: [people.id] }
  }
}]

resource noScanRule 'Microsoft.Insights/scheduledQueryRules@2022-06-15' = {
  name: '${appName}-no-scan'
  location: location
  kind: 'LogAlert'
  properties: {
    displayName: 'EZCloudMap: no scan has finished for 3 hours'
    description: 'Nothing is being watched until scans run again. Look at the app\'s errors in Application Insights.'
    severity: 1
    enabled: true
    scopes: [workspaceID]
    evaluationFrequency: 'PT1H'
    windowSize: 'PT3H'
    autoMitigate: true
    skipQueryValidation: true
    criteria: {
      allOf: [
        {
          query: 'AppTraces | where Message startswith "EZCloudMap scan done" | summarize Scans = count() | where Scans == 0 and now() > datetime(${installedAt}) + 3h | project TimeGenerated = now(), Scans'
          timeAggregation: 'Count'
          operator: 'GreaterThan'
          threshold: 0
          failingPeriods: { numberOfEvaluationPeriods: 1, minFailingPeriodsToAlert: 1 }
        }
      ]
    }
    actions: { actionGroups: [people.id] }
  }
}

// These come from the activity log, so they arrive within minutes and don\'t wait for a scan.
var activityAlerts = [
  {
    name: 'role-given'
    description: 'Someone was given a role on the resource group of EZCloudMap, or on something in it, or activated one. It may also be a role they can activate later.'
    operations: [
      'Microsoft.Authorization/roleAssignments/write'
      // Privileged Identity Management: a role to activate later, and one that is active for a while.
      'Microsoft.Authorization/roleEligibilityScheduleRequests/write'
      'Microsoft.Authorization/roleEligibilityScheduleRequests/whenApprovalRequired/write'
      'Microsoft.Authorization/roleAssignmentScheduleRequests/write'
    ]
  }
  {
    name: 'other-compute'
    description: 'Something else that can run code was created or changed next to EZCloudMap. If it uses the identity of EZCloudMap, it can read the records without setting off the storage alert.'
    operations: [
      // The same types as CodeRunningTypes in WayIn.cs, and the parts of them that have an identity of their
      // own. Change both together.
      // Azure checks this one as part of the others and may never log it on its own.
      'Microsoft.ManagedIdentity/userAssignedIdentities/assign/action'
      'Microsoft.App/containerApps/write'
      'Microsoft.App/jobs/write'
      'Microsoft.App/sessionPools/write'
      'Microsoft.Automation/automationAccounts/write'
      'Microsoft.Batch/batchAccounts/write'
      'Microsoft.Batch/batchAccounts/pools/write'
      'Microsoft.Compute/virtualMachines/write'
      'Microsoft.Compute/virtualMachines/extensions/write'
      'Microsoft.Compute/virtualMachines/runCommand/action'
      'Microsoft.Compute/virtualMachines/runCommands/write'
      'Microsoft.Compute/virtualMachineScaleSets/write'
      'Microsoft.Compute/virtualMachineScaleSets/extensions/write'
      'Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommand/action'
      'Microsoft.Compute/virtualMachineScaleSets/virtualMachines/runCommands/write'
      'Microsoft.ContainerInstance/containerGroups/write'
      'Microsoft.ContainerService/managedClusters/write'
      'Microsoft.ContainerService/managedClusters/runCommand/action'
      'Microsoft.DataFactory/factories/write'
      'Microsoft.Logic/workflows/write'
      'Microsoft.MachineLearningServices/workspaces/write'
      'Microsoft.MachineLearningServices/workspaces/batchEndpoints/write'
      'Microsoft.MachineLearningServices/workspaces/computes/write'
      'Microsoft.MachineLearningServices/workspaces/onlineEndpoints/write'
      'Microsoft.Resources/deploymentScripts/write'
      'Microsoft.Synapse/workspaces/write'
    ]
  }
  {
    name: 'protection-changed'
    description: 'Someone changed the app, its identity, the storage or the key vault of EZCloudMap, or asked for the storage keys.'
    operations: [
      'Microsoft.Storage/storageAccounts/write'
      'Microsoft.Storage/storageAccounts/delete'
      'Microsoft.Storage/storageAccounts/listKeys/action'
      'Microsoft.Storage/storageAccounts/regenerateKey/action'
      'Microsoft.Storage/storageAccounts/localUsers/write'
      'Microsoft.Storage/storageAccounts/objectReplicationPolicies/write'
      'Microsoft.Storage/storageAccounts/blobServices/write'
      'Microsoft.Storage/storageAccounts/blobServices/containers/write'
      'Microsoft.Storage/storageAccounts/blobServices/containers/delete'
      'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/write'
      'Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies/delete'
      'Microsoft.KeyVault/vaults/write'
      'Microsoft.KeyVault/vaults/delete'
      'Microsoft.KeyVault/vaults/accessPolicies/write'
      'Microsoft.KeyVault/vaults/keys/write'
      // Whoever controls the app or can sign in as its identity reads the records as the app.
      'Microsoft.Web/sites/write'
      'Microsoft.Web/sites/config/write'
      'Microsoft.Web/sites/extensions/write'
      'Microsoft.Web/sites/functions/write'
      'Microsoft.Web/sites/slots/write'
      'Microsoft.Web/sites/slots/config/write'
      'Microsoft.Web/sites/basicPublishingCredentialsPolicies/write'
      'Microsoft.ManagedIdentity/userAssignedIdentities/write'
      'Microsoft.ManagedIdentity/userAssignedIdentities/delete'
      'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write'
    ]
  }
  {
    name: 'alerts-silenced'
    description: 'Someone changed the logs or the alerts of EZCloudMap, or paused its alerts. Check that the other alerts still reach you.'
    operations: [
      'Microsoft.AlertsManagement/actionRules/write'
      'Microsoft.AlertsManagement/actionRules/delete'
      'Microsoft.OperationalInsights/workspaces/write'
      'Microsoft.OperationalInsights/workspaces/delete'
      'Microsoft.OperationalInsights/workspaces/purge/action'
      'Microsoft.OperationalInsights/workspaces/tables/write'
      'Microsoft.OperationalInsights/workspaces/tables/delete'
      'Microsoft.OperationalInsights/workspaces/tables/deleteData/action'
      'Microsoft.Insights/components/write'
      'Microsoft.Insights/components/delete'
      // A rule that reshapes log lines on their way in can drop them.
      'Microsoft.Insights/dataCollectionRules/write'
      'Microsoft.Insights/diagnosticSettings/write'
      'Microsoft.Insights/diagnosticSettings/delete'
      'Microsoft.Insights/scheduledQueryRules/write'
      'Microsoft.Insights/scheduledQueryRules/delete'
      'Microsoft.Insights/actionGroups/write'
      'Microsoft.Insights/actionGroups/delete'
      'Microsoft.Insights/activityLogAlerts/write'
      'Microsoft.Insights/activityLogAlerts/delete'
    ]
  }
]

resource activityAlertRules 'Microsoft.Insights/activityLogAlerts@2020-10-01' = [for activityAlert in activityAlerts: {
  name: '${appName}-${activityAlert.name}'
  location: 'global'
  dependsOn: [logAlertRules, noScanRule]
  properties: {
    enabled: true
    description: activityAlert.description
    scopes: [resourceGroup().id]
    condition: {
      allOf: [
        { field: 'category', equals: 'Administrative' }
        { field: 'status', equals: 'Succeeded' }
        { anyOf: map(activityAlert.operations, operation => { field: 'operationName', equals: operation }) }
      ]
    }
    actions: { actionGroups: [{ actionGroupId: people.id }] }
  }
}]
