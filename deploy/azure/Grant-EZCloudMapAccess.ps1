#Requires -Version 7.2
<#
.SYNOPSIS
Gives an installed EZCloudMap its read access and sets up sign-in to its site.

.DESCRIPTION
Run this once after the install, and again whenever you add people or update EZCloudMap. It only
adds what is missing. It asks before each step; use -WhatIf to see the steps without changing
anything, or -Confirm:$false to run without questions.

You need:
- Privileged Role Administrator or Global Administrator in Entra, for the Microsoft Graph permissions
- Owner or User Access Administrator on the management group
- Contributor on the resource group EZCloudMap is installed in
- The Azure CLI, signed in to the right cloud and tenant (az login)

.EXAMPLE
./Grant-EZCloudMapAccess.ps1 -SubscriptionId <id> -ResourceGroup rg-ezcloudmap -AppName ezcloudmap-abc123

.EXAMPLE
./Grant-EZCloudMapAccess.ps1 -SubscriptionId <id> -ResourceGroup rg-ezcloudmap -AppName ezcloudmap-abc123 -Approver dana@example.com -Reader sam@example.com, 'Security team'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][guid] $SubscriptionId,
    [Parameter(Mandatory)][ValidatePattern('^[\w().-]{1,90}$')][string] $ResourceGroup,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9-]{2,60}$')][string] $AppName,

    # What to scan. Everything below the tenant's root management group if left out.
    [ValidatePattern('^[\w().-]{1,90}$')][string] $ManagementGroup,

    # Who can open the site: sign-in names, object IDs of users or groups, or the exact names of groups.
    # A group needs Entra ID P1, and only its direct members get in, not those of groups inside it.
    # Approvers can also accept changes and baselines. That's you, if left out and there are none yet.
    [string[]] $Approver = @(),

    # Can only look.
    [string[]] $Reader = @(),

    # Only needed when the script stops because the sign-in app exists already: its application ID, to say
    # that you checked it and it is yours.
    [guid] $TrustedSignInApp,

    # Also read where Entra sends its own logs. Needs "Access management for Azure resources" turned on.
    [switch] $IncludeEntraLogSettings
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$graphAppId = '00000003-0000-0000-c000-000000000000'
$readerRoleId = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'
$signInSettingName = 'OVERRIDE_USE_MI_FIC_ASSERTION_CLIENTID'

# Directory.Read.All: names of users, groups and apps, and who is in which group.
# Application.Read.All: certificates, secrets' dates, and federated credentials of apps.
# RoleManagement.Read.Directory: who holds or can activate Entra roles.
# Policy.Read.All: Conditional Access policies.
# AuditLog.Read.All: who made a change in Entra.
$graphPermissions = 'Directory.Read.All', 'Application.Read.All', 'RoleManagement.Read.Directory', 'Policy.Read.All', 'AuditLog.Read.All'

$siteRoles = @(
    @{ id = '5d0b6ce5-6c04-4b0e-9a3f-0c6f6a0f2b11'; value = 'Reader'; description = 'See the map, findings and changes.' }
    @{ id = 'c1f7a3de-90c2-4c55-8a41-7be1b5f6a922'; value = 'Approver'; description = 'Everything a reader can do, and approve changes, baselines and CAs.' }
)

function Invoke-Azure([string[]] $Arguments) {
    $output = & az @Arguments --output json --only-show-errors
    if ($LASTEXITCODE -ne 0) {
        throw "The Azure CLI failed: az $($Arguments[0..1] -join ' '). Run az login and try again."
    }
    return ($output | Out-String | ConvertFrom-Json)
}

function Get-Token([string] $Resource) {
    $token = Invoke-Azure @('account', 'get-access-token', '--resource', $Resource, '--tenant', $tenantId)
    return ConvertTo-SecureString $token.accessToken -AsPlainText -Force
}

function Send-Request([string] $Method, [string] $Url, [securestring] $Token, [object] $Body, [switch] $AllowMissing, [hashtable] $Headers = @{}) {
    $request = @{ Method = $Method; Uri = $Url; Authentication = 'Bearer'; Token = $Token; Headers = $Headers }
    if ($null -ne $Body) {
        $request.Body = ConvertTo-Json -InputObject $Body -Depth 20 -Compress
        $request.ContentType = 'application/json; charset=utf-8'
    }
    try {
        return Invoke-RestMethod @request
    }
    catch {
        $hasResponse = $_.Exception.PSObject.Properties['Response'] -and $_.Exception.Response
        if ($AllowMissing -and $hasResponse -and [int] $_.Exception.Response.StatusCode -eq 404) {
            return $null
        }
        # Some refusals have no text of their own. The status is all there is then.
        $detail = [string]::IsNullOrWhiteSpace("$($_.ErrorDetails)") ? $_.Exception.Message : "$($_.ErrorDetails)"
        throw "$Method $(([uri] $Url).AbsolutePath) failed. $detail"
    }
}

function Send-Graph([string] $Method, [string] $Path, [object] $Body, [switch] $AllowMissing, [hashtable] $Headers = @{}) {
    return Send-Request $Method "$graphUrl/v1.0$Path" $graphToken $Body -AllowMissing:$AllowMissing -Headers $Headers
}

function Send-Arm([string] $Method, [string] $Path, [object] $Body, [switch] $AllowMissing) {
    return Send-Request $Method "$armUrl$Path" $armToken $Body -AllowMissing:$AllowMissing
}

function Get-GraphItems([string] $Path) {
    $items = @()
    $page = Send-Graph GET $Path
    while ($true) {
        $items += @($page.value)
        if (-not $page.PSObject.Properties['@odata.nextLink']) { return $items }
        $page = Send-Request GET $page.'@odata.nextLink' $graphToken
    }
}

# A new app or identity takes a moment to exist everywhere in Entra.
function Wait-Until([scriptblock] $Try) {
    for ($attempt = 1; ; $attempt++) {
        try { return & $Try }
        catch {
            if ($attempt -eq 6) { throw }
            Start-Sleep -Seconds (5 * $attempt)
        }
    }
}

function ConvertTo-FilterText([string] $Text) {
    return [uri]::EscapeDataString($Text.Replace("'", "''"))
}

function Find-UserOrGroup([string] $Name) {
    if ($Name -like '*@*') {
        $user = Send-Graph GET "/users/$([uri]::EscapeDataString($Name))?`$select=id" -AllowMissing
        if (-not $user) { throw "There is no user called $Name in this tenant." }
        return @{ id = $user.id; isGroup = $false }
    }
    if ($Name -as [guid]) {
        $found = Send-Graph GET "/directoryObjects/$Name" -AllowMissing
        if (-not $found) { throw "There is no user or group with the object ID $Name in this tenant." }
        if ($found.'@odata.type' -eq '#microsoft.graph.user') { return @{ id = $found.id; isGroup = $false } }
        if ($found.'@odata.type' -ne '#microsoft.graph.group') { throw "$Name is not a user or a group." }
        $groups = @($found)
    }
    else {
        $groups = @(Get-GraphItems "/groups?`$filter=displayName eq '$(ConvertTo-FilterText $Name)'&`$select=id,displayName,securityEnabled")
    }
    if ($groups.Count -eq 0) { throw "There is no group called '$Name'. For a user, give the full sign-in name, such as dana@example.com." }
    if ($groups.Count -gt 1) { throw "$($groups.Count) groups are called '$Name'. Give the object ID of the right one: $($groups.id -join ', ')" }
    if (-not $groups[0].securityEnabled) { throw "The group '$Name' is not a security group, so it can't be given access." }
    return @{ id = $groups[0].id; isGroup = $true }
}

function Assert-GroupsCanBeAssigned {
    try { $products = Get-GraphItems '/subscribedSkus' }
    catch {
        Write-Warning "Could not check for Entra ID P1, which giving a group access needs. $($_.Exception.Message)"
        return
    }
    $plans = $products | Where-Object { $_.capabilityStatus -in 'Enabled', 'Warning' } | ForEach-Object { $_.servicePlans.servicePlanName }
    if (-not ($plans -like 'AAD_PREMIUM*')) {
        throw 'Giving a group access needs Entra ID P1, and this tenant does not have it. List the people one by one instead.'
    }
}

function Add-AppRole([string] $PrincipalId, [string] $ResourceId, [string] $RoleId) {
    $held = Get-GraphItems "/servicePrincipals/$ResourceId/appRoleAssignedTo?`$top=999" |
        Where-Object { $_.principalId -eq $PrincipalId -and $_.appRoleId -eq $RoleId }
    if (-not $held) {
        Wait-Until {
            Send-Graph POST "/servicePrincipals/$ResourceId/appRoleAssignedTo" @{
                principalId = $PrincipalId; resourceId = $ResourceId; appRoleId = $RoleId
            }
        } | Out-Null
    }
}

function Add-ReaderRole([string] $Scope, [string] $PrincipalId) {
    $api = 'api-version=2022-04-01'
    $filter = [uri]::EscapeDataString("principalId eq '$PrincipalId'")
    $assignments = (Send-Arm GET "$Scope/providers/Microsoft.Authorization/roleAssignments?$api&`$filter=$filter").value
    # The list also holds roles on single subscriptions below, and those are not enough.
    $held = $assignments | Where-Object { $_.properties.roleDefinitionId -like "*/$readerRoleId" -and $_.properties.scope -eq $Scope }
    if ($held) { return }
    Wait-Until {
        Send-Arm PUT "$Scope/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid())?$api" @{
            properties = @{
                roleDefinitionId = "/providers/Microsoft.Authorization/roleDefinitions/$readerRoleId"
                principalId = $PrincipalId
                principalType = 'ServicePrincipal'
            }
        }
    } | Out-Null
}

# ---------- Look up what is there ----------

$cloud = Invoke-Azure @('cloud', 'show')
$armUrl = $cloud.endpoints.resourceManager.TrimEnd('/')
$graphUrl = $cloud.endpoints.microsoftGraphResourceId.TrimEnd('/')
$signInUrl = $cloud.endpoints.activeDirectory.TrimEnd('/')
$tokenAudience = switch ($cloud.name) {
    'AzureCloud' { 'api://AzureADTokenExchange' }
    'AzureUSGovernment' { 'api://AzureADTokenExchangeUSGov' }
    default { throw "EZCloudMap doesn't support the cloud $($cloud.name) yet." }
}
$tenantId = (Invoke-Azure @('account', 'show', '--subscription', "$SubscriptionId")).tenantId
if (-not $ManagementGroup) { $ManagementGroup = $tenantId }
$armToken = Get-Token $armUrl
$graphToken = Get-Token $graphUrl

$sitePath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Web/sites/$AppName"
$site = Send-Arm GET "${sitePath}?api-version=2024-04-01"
$siteUrl = "https://$($site.properties.defaultHostName)"
$identities = @($site.identity.userAssignedIdentities.PSObject.Properties)
if ($identities.Count -ne 1) { throw "$AppName should have exactly one identity, but has $($identities.Count)." }
$identityObjectId = $identities[0].Value.principalId

$graphService = @(Get-GraphItems "/servicePrincipals?`$filter=appId eq '$graphAppId'&`$select=id,appRoles")[0]

# The unique name ties the app registration to this install, so running this again finds the same one.
# The monitor looks for it too.
$appPath = "/applications(uniqueName='$AppName-sign-in')"
$appDisplayName = "EZCloudMap ($AppName)"
$signInApp = Send-Graph GET $appPath -AllowMissing
$signInService = $null
if ($signInApp) {
    # Anyone in the tenant may be allowed to register apps, and could have made one with this name first.
    # Its owner could let people in. The app this site already signs in with was made by an earlier run.
    $signIn = (Send-Arm GET "$sitePath/config/authsettingsV2?api-version=2024-04-01").properties | ConvertTo-Json -Depth 20 | ConvertFrom-Json -AsHashtable
    $currentClientId = "$(${signIn}?['identityProviders']?['azureActiveDirectory']?['registration']?['clientId'])"
    if ($signInApp.appId -ne $currentClientId -and $signInApp.appId -ne "$TrustedSignInApp") {
        $owners = @(Get-GraphItems "/applications/$($signInApp.id)/owners?`$select=id,displayName" | ForEach-Object { $_.displayName }) -join ', '
        throw "There already is a sign-in app called '$AppName-sign-in', and this site doesn't use it. It was made on $($signInApp.createdDateTime). Its owners: $($owners ? $owners : 'none'). If it is yours, because a run of this script stopped halfway or an update left out signInClientId, run this again with -TrustedSignInApp $($signInApp.appId). If not, someone else prepared it and could let people in: delete it permanently in Entra, under App registrations, and run this again."
    }
    $signInService = Get-GraphItems "/servicePrincipals?`$filter=appId eq '$($signInApp.appId)'" | Select-Object -First 1
}
elseif (Get-GraphItems "/directory/deletedItems/microsoft.graph.application?`$filter=displayName eq '$(ConvertTo-FilterText $appDisplayName)'") {
    throw "The sign-in app '$appDisplayName' was deleted, but Entra keeps its name for 30 days. Open App registrations, Deleted applications in Entra, restore it or delete it permanently, and run this again."
}

$approverRoleId = ($siteRoles | Where-Object { $_.value -eq 'Approver' }).id
$hasApprover = $signInService -and
    (Get-GraphItems "/servicePrincipals/$($signInService.id)/appRoleAssignedTo?`$top=999" | Where-Object { $_.appRoleId -eq $approverRoleId })
if (-not $Approver -and -not $hasApprover) { $Approver = @((Send-Graph GET '/me?$select=userPrincipalName').userPrincipalName) }

$people = [ordered]@{}
foreach ($name in $Reader) { $people[$name] = 'Reader' }
foreach ($name in $Approver) { $people[$name] = 'Approver' }
# Finds typing mistakes before anything is changed.
$found = @{}
foreach ($name in $people.Keys) { $found[$name] = Find-UserOrGroup $name }
if ($found.Values | Where-Object { $_.isGroup }) { Assert-GroupsCanBeAssigned }

# ---------- 1. Read access to the directory ----------

if ($PSCmdlet.ShouldProcess("Tenant $tenantId", "Let $AppName read the directory ($($graphPermissions -join ', '))")) {
    foreach ($permission in $graphPermissions) {
        $role = $graphService.appRoles | Where-Object { $_.value -eq $permission -and $_.allowedMemberTypes -contains 'Application' }
        if (-not $role) { throw "Microsoft Graph has no permission called $permission in this cloud." }
        Add-AppRole $identityObjectId $graphService.id $role.id
    }
    Write-Host "Directory read access is in place."
}

# ---------- 2. Read access to Azure ----------

if ($PSCmdlet.ShouldProcess("Management group $ManagementGroup and everything below it", "Give $AppName the Reader role")) {
    Add-ReaderRole "/providers/Microsoft.Management/managementGroups/$ManagementGroup" $identityObjectId
    Write-Host "Azure read access is in place."
}
if ($IncludeEntraLogSettings -and $PSCmdlet.ShouldProcess('The log settings of Entra itself', "Give $AppName the Reader role")) {
    Add-ReaderRole '/providers/microsoft.aadiam' $identityObjectId
    Write-Host "Access to Entra's log settings is in place."
}

# ---------- 3. Sign-in to the site ----------

$whoGetsIn = $people.Count ? "let in $(($people.Keys | ForEach-Object { "$_ ($($people[$_]))" }) -join ', ')" : 'keep who has access as it is'
if (-not $PSCmdlet.ShouldProcess("Tenant $tenantId", "Create or update the sign-in app for $siteUrl, and $whoGetsIn")) { return }

# Only the site's own addresses. An extra one, left by an owner of the app, would receive people's sign-ins.
$redirectUrls = @(@($site.properties.defaultHostName) + $site.properties.hostNames | Sort-Object -Unique | ForEach-Object { "https://$_/.auth/login/aad/callback" })
$appSettings = @{
    displayName = $appDisplayName
    signInAudience = 'AzureADMyOrg'
    web = @{
        homePageUrl = $siteUrl
        redirectUris = $redirectUrls
        implicitGrantSettings = @{ enableIdTokenIssuance = $true; enableAccessTokenIssuance = $false }
    }
    spa = @{ redirectUris = @() }
    publicClient = @{ redirectUris = @() }
    appRoles = @($siteRoles | ForEach-Object {
            @{ id = $_.id; value = $_.value; displayName = $_.value; description = $_.description; isEnabled = $true; allowedMemberTypes = @('User') }
        })
}
if ($signInApp) {
    Send-Graph PATCH "/applications/$($signInApp.id)" $appSettings | Out-Null
}
else {
    # Graph only accepts a unique name this way, not when creating an app with POST.
    $signInApp = Send-Graph PATCH $appPath $appSettings -Headers @{ Prefer = 'create-if-missing' }
}

# The app's own identity proves who it is, so there is no client secret that can leak or expire.
$trust = @{
    name = 'ezcloudmap'
    issuer = "$signInUrl/$tenantId/v2.0"
    subject = $identityObjectId
    audiences = @($tokenAudience)
}
$trustPath = "/applications/$($signInApp.id)/federatedIdentityCredentials"
$existingTrust = @(Wait-Until { Get-GraphItems $trustPath }) | Where-Object { $_.name -eq $trust.name }
if (-not $existingTrust) {
    Wait-Until { Send-Graph POST $trustPath $trust } | Out-Null
}
elseif ($existingTrust.subject -ne $trust.subject -or $existingTrust.issuer -ne $trust.issuer) {
    $trust.Remove('name')
    Send-Graph PATCH "$trustPath/$($existingTrust.id)" $trust | Out-Null
}

if (-not $signInService) {
    # The tag puts it in Entra's list of enterprise applications, where you manage who has access.
    $signInService = Wait-Until { Send-Graph POST '/servicePrincipals' @{ appId = $signInApp.appId; tags = @('WindowsAzureActiveDirectoryIntegratedApp') } }
}
# Only people who were given a role get a token for the site at all.
Wait-Until { Send-Graph PATCH "/servicePrincipals/$($signInService.id)" @{ appRoleAssignmentRequired = $true } } | Out-Null

# Agrees to the sign-in scopes once, so nobody sees a consent screen.
$consent = @(Get-GraphItems "/oauth2PermissionGrants?`$filter=clientId eq '$($signInService.id)'") |
    Where-Object { $_.consentType -eq 'AllPrincipals' -and $_.resourceId -eq $graphService.id }
if (-not $consent) {
    Send-Graph POST '/oauth2PermissionGrants' @{
        clientId = $signInService.id; consentType = 'AllPrincipals'; resourceId = $graphService.id; scope = 'openid profile email'
    } | Out-Null
}
foreach ($name in $people.Keys) {
    $roleId = ($siteRoles | Where-Object { $_.value -eq $people[$name] }).id
    Add-AppRole $found[$name].id $signInService.id $roleId
}

Send-Arm PUT "$sitePath/config/authsettingsV2?api-version=2024-04-01" @{
    properties = @{
        platform = @{ enabled = $true }
        globalValidation = @{
            requireAuthentication = $true
            unauthenticatedClientAction = 'RedirectToLoginPage'
            redirectToProvider = 'azureactivedirectory'
        }
        identityProviders = @{
            azureActiveDirectory = @{
                enabled = $true
                registration = @{
                    openIdIssuer = "$signInUrl/$tenantId/v2.0"
                    clientId = $signInApp.appId
                    clientSecretSettingName = $signInSettingName
                }
                validation = @{ allowedAudiences = @($signInApp.appId) }
            }
        }
        # The same as in main.bicep, which says why.
        login = @{
            cookieExpiration = @{ convention = 'FixedTime'; timeToExpiration = '01:00:00' }
            tokenStore = @{ enabled = $false; tokenRefreshExtensionHours = 0 }
        }
    }
} | Out-Null

# ---------- Check the result ----------

Wait-Until {
    if (-not (Send-Graph GET "/servicePrincipals/$($signInService.id)?`$select=appRoleAssignmentRequired").appRoleAssignmentRequired) {
        throw "People without a role can still sign in to '$appDisplayName'. In Entra, open it under Enterprise applications, Properties, and turn on 'Assignment required'."
    }
}
$network = (Send-Arm GET "$sitePath/config/web?api-version=2024-04-01").properties
$allowedRanges = @($network.ipSecurityRestrictions | Where-Object { $_ -and $_.action -eq 'Allow' -and $_.ipAddress -ne 'Any' } | ForEach-Object { $_.ipAddress })

$whoCanOpen = @(Get-GraphItems "/servicePrincipals/$($signInService.id)/appRoleAssignedTo?`$top=999") | ForEach-Object {
    $assignedRoleId = $_.appRoleId
    $siteRole = $siteRoles | Where-Object { $_.id -eq $assignedRoleId }
    "  $($_.principalDisplayName): $($siteRole ? $siteRole.value : 'no role, so refused')"
}

Write-Host "Done. Open $siteUrl. Only people who were given a role can sign in. Make sure you know all of them:"
$whoCanOpen | ForEach-Object { Write-Host $_ }
# An owner can manage the app without any admin role. Whoever created it is one.
$owners = @('applications/' + $signInApp.id; 'servicePrincipals/' + $signInService.id) |
    ForEach-Object { Get-GraphItems "/$_/owners?`$select=id,displayName" } | Sort-Object id -Unique
if ($owners) {
    Write-Host "These people own the sign-in app, so they can let others in. Remove the ones who shouldn't, in Entra under Owners:"
    $owners | ForEach-Object { Write-Host "  $($_.displayName)" }
}
Write-Host "When you update EZCloudMap, pass these: signInClientId=$($signInApp.appId) allowedIpRanges=`"$($allowedRanges -join ',')`""
if (-not $allowedRanges) { Write-Host 'The sign-in page can be reached from any address. Set allowedIpRanges to limit that.' }
Write-Warning @"
Two steps are NOT done, and this script can't do them.
1. Confirm the email address for the alerts. Azure sends it a code that is valid for 30 minutes after the
   install. Without it, the alerts may never arrive. If the code has expired, open the action group
   '$AppName-alerts' in the Azure portal and select Resend.
2. Require multifactor sign-in for this site. It needs Entra ID P1 and the Conditional Access Administrator
   role. In Entra, open Conditional Access and create a policy:
  Users: all users, except your emergency access accounts
  Target resources: the app '$appDisplayName'
  Grant: require multifactor authentication, and a compliant device if you manage devices with Intune
  Enable policy: On
"@
