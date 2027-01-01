using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Samples;

/// A made-up company with realistic problems, for the demo on the website and for tests.
public class SampleTenant
{
    private const string Payments = "/subscriptions/10000000-0000-0000-0000-000000000001";
    private const string Web = "/subscriptions/10000000-0000-0000-0000-000000000002";
    private const string Shared = "/subscriptions/10000000-0000-0000-0000-000000000003";
    private const string Sandbox = "/subscriptions/10000000-0000-0000-0000-000000000004";
    private const string PaymentsGroup = Payments + "/resourcegroups/rg-payments";
    private const string WebGroup = Web + "/resourcegroups/rg-web";
    private const string SharedGroup = Shared + "/resourcegroups/rg-shared";
    private const string SandboxGroup = Sandbox + "/resourcegroups/rg-sandbox";

    private static readonly DateTimeOffset BaselineTime = new(2026, 12, 18, 14, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset CurrentTime = new(2026, 12, 31, 14, 0, 0, TimeSpan.Zero);

    private readonly SampleCertificates _certificates;
    private readonly string _billingCertificate;
    private readonly string _hrCertificate;
    private readonly string _backupCertificate;
    private readonly string _intuneCertificate;
    private SnapshotBuilder _builder = new();

    public Snapshot Baseline { get; }
    public Snapshot Current { get; }
    public List<byte[]> TrustedCAs { get; }

    public SampleTenant()
    {
        _certificates = new SampleCertificates(new DateTimeOffset(2026, 9, 19, 0, 0, 0, TimeSpan.Zero));
        _billingCertificate = _certificates.MakeFromTrustedCA("billing-sync");
        _hrCertificate = _certificates.MakeSelfSigned("hr-connector");
        _backupCertificate = _certificates.MakeSelfSigned("backup-runner");
        _intuneCertificate = _certificates.MakeFromUnknownCA("intune-bridge", "CN=Corp Root");
        TrustedCAs = [_certificates.TrustedCA];
        Baseline = Build(isCurrent: false);
        Current = Build(isCurrent: true);
    }

    private Snapshot Build(bool isCurrent)
    {
        _builder = new SnapshotBuilder
        {
            TenantID = "20000000-0000-0000-0000-000000000000",
            TenantName = "Fabrikam",
        };
        AddScopes();
        AddRoles();
        AddPeople(isCurrent);
        AddPayments(isCurrent);
        AddWeb();
        AddShared(isCurrent);
        AddSandbox(isCurrent);
        AddApps(isCurrent);
        AddCoverage();
        return _builder.Build(isCurrent ? CurrentTime : BaselineTime);
    }

    private void AddScopes()
    {
        string top = CloudIDs.ForManagementGroup("fabrikam");
        string production = CloudIDs.ForManagementGroup("mg-production");
        string shared = CloudIDs.ForManagementGroup("mg-shared");
        _builder.AddNode(new CloudNode(CloudIDs.RootScope, NodeTypes.RootScope, "Tenant root"));
        _builder.AddNode(new CloudNode(top, NodeTypes.ManagementGroup, "Fabrikam", CloudIDs.RootScope));
        _builder.AddNode(new CloudNode(production, NodeTypes.ManagementGroup, "mg-production", top));
        _builder.AddNode(new CloudNode(shared, NodeTypes.ManagementGroup, "mg-shared", top));
        _builder.AddNode(new CloudNode(Payments, NodeTypes.Subscription, "prod-payments", production));
        _builder.AddNode(new CloudNode(Web, NodeTypes.Subscription, "prod-web", production));
        _builder.AddNode(new CloudNode(Shared, NodeTypes.Subscription, "shared-services", shared));
        _builder.AddNode(new CloudNode(Sandbox, NodeTypes.Subscription, "dev-sandbox", top));
        foreach (string groupID in new List<string> { PaymentsGroup, WebGroup, SharedGroup, SandboxGroup })
        {
            _builder.AddNode(
                new CloudNode(groupID, NodeTypes.ResourceGroup, groupID.Split('/').Last(), CloudIDs.GetContainer(groupID))
            );
        }
        AddPolicy(top, "allowed-regions", "Allowed regions", "Default");
        AddPolicy(production, "no-public-ip", "No public IP addresses", "DoNotEnforce");
        AddPolicy(production, "no-public-paas", "Block public network access", "Default");
        AddPolicy(shared, "require-tags", "Require tags", "Default");
        _builder.AddNode(
            new CloudNode($"{PaymentsGroup}/providers/microsoft.authorization/policyexemptions/kv-legacy",
                NodeTypes.PolicyExemption, "kv-payments legacy clients", PaymentsGroup)
                .With(SettingNames.Category, "Waiver")
        );
        _builder.AddNode(
            new CloudNode($"{SharedGroup}/providers/microsoft.authorization/locks/no-delete",
                NodeTypes.ResourceLock, "no-delete", SharedGroup)
                .With(SettingNames.Level, "CanNotDelete")
        );
    }

    private void AddPolicy(string scopeID, string policyName, string displayName, string enforcementMode)
    {
        _builder.AddNode(
            new CloudNode($"{scopeID}/providers/microsoft.authorization/policyassignments/{policyName}",
                NodeTypes.PolicyAssignment, displayName, scopeID)
                .With(SettingNames.EnforcementMode, enforcementMode)
        );
    }

    private void AddRoles()
    {
        AddRole("owner", "Owner", ["*"], [], []);
        AddRole("contributor", "Contributor", ["*"],
            ["microsoft.authorization/*/write", "microsoft.authorization/*/delete"], []);
        AddRole("reader", "Reader", ["*/read"], [], []);
        AddRole("blob-reader", "Storage Blob Data Reader",
            ["microsoft.storage/storageaccounts/blobservices/containers/read"], [],
            ["microsoft.storage/storageaccounts/blobservices/containers/blobs/read"]);
    }

    private void AddRole(
        string roleKey,
        string roleName,
        List<string> actions,
        List<string> notActions,
        List<string> dataActions
    )
    {
        _builder.AddNode(
            new CloudNode("role:" + roleKey, NodeTypes.RoleDefinition, roleName)
                .With(SettingNames.CustomRole, "false")
                .WithList(SettingNames.Actions, actions)
                .WithList(SettingNames.NotActions, notActions)
                .WithList(SettingNames.DataActions, dataActions)
        );
    }

    private void AddPeople(bool isCurrent)
    {
        AddUser("dana", "dana.reyes@fabrikam.example", "Member");
        AddUser("moreno", "j.moreno@fabrikam.example", "Member");
        AddUser("okafor", "r.okafor@fabrikam.example", "Member");
        AddUser("vendor", "sam@contoso-consulting.example", "Guest");
        AddGroup("platform", "Platform Engineers");
        AddGroup("vendors", "Vendors");
        AddLink("dana", "platform", EdgeKinds.Member, "member of");
        AddLink("okafor", "platform", EdgeKinds.Member, "member of");
        AddLink("vendors", "platform", EdgeKinds.Member, "member of");
        if (isCurrent)
        {
            AddLink("vendor", "vendors", EdgeKinds.Member, "member of");
        }
        Assign("dana", Shared, "owner", "Owner", CloudEdge.EligibleState);
        Assign("moreno", Payments, "owner", "Owner", CloudEdge.ActiveState);
        Assign("platform", WebGroup, "contributor", "Contributor", CloudEdge.ActiveState);
        Assign("platform", Payments, "reader", "Reader", CloudEdge.ActiveState);
        _builder.AddNode(
            new CloudNode(CloudIDs.ForDirectoryRole("global-admin"), NodeTypes.DirectoryRole, "Global Administrator")
        );
        _builder.AddEdge(
            new CloudEdge(CloudIDs.ForEntra("dana"), CloudIDs.ForDirectoryRole("global-admin"),
                EdgeKinds.DirectoryRole, "Global Administrator", CloudEdge.EligibleState, null)
        );
        _builder.AddNode(
            new CloudNode("conditional-access:mfa", NodeTypes.ConditionalAccess, "Require multifactor sign-in")
                .With(SettingNames.State, "enabled")
        );
    }

    private void AddPayments(bool isCurrent)
    {
        string vaultID = AddResource(PaymentsGroup, ResourceTypes.KeyVault, "kv-payments", vault =>
            vault
                .With(SettingNames.RbacAuthorization, "false")
                .With(SettingNames.PurgeProtection, "true")
                .With(SettingNames.PublicNetworkAccess, "Enabled")
                .With(SettingNames.DefaultAction, "Allow")
        );
        AddAccessPolicy("platform", vaultID, "secrets/get secrets/list");
        AddAccessPolicy("payments-api", vaultID, "secrets/get");
        AddLogSetting(vaultID, "audit");

        List<string> sqlRanges = ["198.51.100.0-198.51.100.255"];
        if (isCurrent)
        {
            sqlRanges.Add("203.0.113.0-203.0.113.255");
        }
        string sqlID = AddResource(PaymentsGroup, ResourceTypes.SqlServer, "sql-payments", sqlServer =>
            sqlServer
                .With(SettingNames.PublicNetworkAccess, "Enabled")
                .With(SettingNames.MinimumTls, "1.2")
                .With(SettingNames.EntraOnlySignIn, "true")
                .WithList(SettingNames.AllowedIPRanges, sqlRanges)
        );
        string networkID = AddResource(PaymentsGroup, ResourceTypes.VirtualNetwork, "vnet-payments", network =>
            network
                .WithList(SettingNames.Subnets, ["snet-app", "snet-data", "snet-jump", "snet-build"])
                .WithList(SettingNames.SubnetsWithoutRules, ["snet-build"])
        );
        _builder.AddEdge(new CloudEdge(networkID, sqlID, EdgeKinds.PrivateLink, "private link"));

        string openTo = isCurrent ? "*" : "198.51.100.0/24";
        string rulesID = AddResource(PaymentsGroup, ResourceTypes.NetworkSecurityGroup, "nsg-jump", ruleSet =>
            ruleSet
                .WithList(SettingNames.InboundRules,
                    [new InboundRule(200, true, "tcp", [openTo], ["22"], "allow-ssh").ToText()])
                .WithList(ResourceMapper.AppliesToList, [networkID + "/subnets/snet-jump"])
        );
        string addressID = AddResource(PaymentsGroup, ResourceTypes.PublicIPAddress, "pip-jump", address =>
            address.With(SettingNames.PublicIPAddress, "192.0.2.44")
        );
        string interfaceID = AddResource(PaymentsGroup, ResourceTypes.NetworkInterface, "nic-jump", networkInterface =>
            networkInterface
                .With(SettingNames.SubnetID, networkID + "/subnets/snet-jump")
                .With(SettingNames.NetworkSecurityGroup, rulesID)
                .WithList(ResourceMapper.PublicIPsList, [addressID])
        );
        string machineID = AddResource(PaymentsGroup, ResourceTypes.VirtualMachine, "vm-jump-01", machine =>
            machine.WithList(ResourceMapper.NetworkInterfacesList, [interfaceID])
        );
        AddIdentity("id-jump", machineID);
        Assign("id-jump", PaymentsGroup, "contributor", "Contributor", CloudEdge.ActiveState);
        string apiID = AddResource(PaymentsGroup, ResourceTypes.WebApp, "payments-api", app =>
            app.With(SettingNames.DefaultAction, "Allow")
        );
        AddIdentity("payments-api", apiID);
        AddDefender(Payments, ["Arm", "KeyVaults", "SqlServers", "VirtualMachines", "AppServices"]);
    }

    private void AddWeb()
    {
        string clusterID = AddResource(WebGroup, ResourceTypes.Kubernetes, "aks-web", cluster =>
            cluster
                .With(SettingNames.PrivateCluster, "false")
                .With(SettingNames.LocalAuthDisabled, "true")
        );
        AddLogSetting(clusterID, "kube-audit-admin");
        string cosmosID = AddResource(WebGroup, ResourceTypes.CosmosDB, "cosmos-orders", cosmos =>
            cosmos
                .With(SettingNames.PublicNetworkAccess, "Disabled")
                .With(SettingNames.LocalAuthDisabled, "true")
        );
        AddLogSetting(cosmosID, "DataPlaneRequests");
        AddResource(WebGroup, ResourceTypes.StorageAccount, "stwebassets", storage =>
            storage
                .With(SettingNames.AnonymousAccess, "true")
                .With(SettingNames.SharedKeyAccess, "false")
                .With(SettingNames.MinimumTls, "TLS1_2")
                .With(SettingNames.DefaultAction, "Allow")
        );
        string networkID = AddResource(WebGroup, ResourceTypes.VirtualNetwork, "vnet-web", network =>
            network.WithList(SettingNames.Subnets, ["snet-aks", "snet-private"])
        );
        _builder.AddEdge(new CloudEdge(networkID, cosmosID, EdgeKinds.PrivateLink, "private link"));
        AddLogSetting(Web, "Administrative");
        AddDefender(Web, ["Arm", "Containers", "StorageAccounts", "CosmosDbs"]);
    }

    private void AddShared(bool isCurrent)
    {
        string workspaceID = AddResource(SharedGroup, ResourceTypes.LogWorkspace, "log-security", workspace =>
            workspace
                .With(SettingNames.WorkspaceID, "30000000-0000-0000-0000-000000000000")
                .With(SettingNames.SentinelEnabled, "true")
        );
        AddRule(workspaceID, "Key Vault mass secret read", !isCurrent,
            "AzureDiagnostics | where ResourceType == 'VAULTS' | summarize count() by CallerIPAddress");
        AddRule(workspaceID, "User added to a sensitive group", true,
            "AuditLogs | where OperationName == 'Add member to group'");
        AddRule(workspaceID, "Azure role granted", true,
            "AzureActivity | where OperationNameValue =~ 'Microsoft.Authorization/roleAssignments/write'");
        _builder.AddNode(
            new CloudNode(workspaceID + "/sentinel-automation/close-low", NodeTypes.SentinelAutomation,
                "Close low severity", workspaceID)
                .With(SettingNames.Enabled, "true")
                .With(SettingNames.ClosesIncidents, "true")
        );
        foreach (string tableName in new List<string> { "AzureActivity", "AuditLogs", "AzureDiagnostics" })
        {
            _builder.AddNode(
                new CloudNode($"{workspaceID}/table/{tableName.ToLowerInvariant()}", NodeTypes.LogTable, tableName, workspaceID)
                    .With(SettingNames.LastRow, (isCurrent ? CurrentTime : BaselineTime).AddMinutes(-20).ToString("O"))
            );
        }
        AddLogSetting(Shared, "Administrative");
        AddLogSetting(Sandbox, "Administrative");
        AddLogSetting(CloudIDs.RootScope, "AuditLogs");
        string hubID = AddResource(SharedGroup, ResourceTypes.VirtualNetwork, "vnet-hub", network =>
            network.WithList(SettingNames.Subnets, ["GatewaySubnet", "snet-dns"])
        );
        AddPeering(hubID, PaymentsGroup, "vnet-payments");
        AddPeering(hubID, WebGroup, "vnet-web");
        string vaultID = AddResource(SharedGroup, ResourceTypes.KeyVault, "kv-shared", vault =>
            vault
                .With(SettingNames.RbacAuthorization, "true")
                .With(SettingNames.PurgeProtection, "true")
                .With(SettingNames.PublicNetworkAccess, "Disabled")
        );
        AddLogSetting(vaultID, "audit");
        AddDefender(Shared, ["Arm", "KeyVaults"]);
    }

    private void AddSandbox(bool isCurrent)
    {
        AddResource(SandboxGroup, ResourceTypes.KeyVault, "kv-sandbox", vault =>
            vault
                .With(SettingNames.RbacAuthorization, "true")
                .With(SettingNames.PurgeProtection, "false")
                .With(SettingNames.DefaultAction, "Deny")
                .WithList(SettingNames.AllowedIPRanges, ["198.51.100.0/24"])
        );
        if (isCurrent)
        {
            AddResource(SandboxGroup, ResourceTypes.StorageAccount, "stsandboxlogs", storage =>
                storage
                    .With(SettingNames.AnonymousAccess, "false")
                    .With(SettingNames.SharedKeyAccess, "true")
                    .With(SettingNames.MinimumTls, "TLS1_2")
                    .With(SettingNames.DefaultAction, "Deny")
            );
        }
        AddDefender(Sandbox, []);
    }

    private void AddApps(bool isCurrent)
    {
        AddApp("svc-deploy-legacy");
        AddCredential("svc-deploy-legacy", "2027-03-04", "2025-03-04", secret => secret
            .With(SettingNames.CredentialType, CredentialTypes.Secret));
        AddPermission("svc-deploy-legacy", "Application.ReadWrite.All");
        AddLink("moreno", "svc-deploy-legacy", EdgeKinds.Owner, "owner of");
        if (isCurrent)
        {
            Assign("svc-deploy-legacy", Payments, "owner", "Owner", CloudEdge.ActiveState);
        }
        AddApp("billing-sync");
        AddCertificate("billing-sync", _billingCertificate, "2027-09-19");
        AddApp("hr-connector");
        AddCertificate("hr-connector", _hrCertificate, "2027-09-19");
        AddPermission("hr-connector", "User.Read.All");
        AddApp("backup-runner");
        AddCertificate("backup-runner", _backupCertificate, "2027-09-19");
        Assign("backup-runner", SharedGroup, "contributor", "Contributor", CloudEdge.ActiveState);
        AddApp("archive-job");
        Assign("archive-job", WebGroup, "blob-reader", "Storage Blob Data Reader", CloudEdge.ActiveState);
        if (isCurrent)
        {
            AddCertificate("archive-job", _backupCertificate, "2027-09-19");
        }
        AddApp("intune-bridge");
        AddCertificate("intune-bridge", _intuneCertificate, "2027-01-14");
        AddPermission("intune-bridge", "DeviceManagementConfiguration.ReadWrite.All");
        AddApp("github-deploy");
        AddCredential("github-deploy", null, null, federated => federated
            .With(SettingNames.CredentialType, CredentialTypes.Federated)
            .With(SettingNames.Issuer, "https://token.actions.githubusercontent.com")
            .With(SettingNames.Subject, "repo:fabrikam/web:ref:refs/heads/main"));
        Assign("github-deploy", WebGroup, "contributor", "Contributor", CloudEdge.ActiveState);
    }

    private void AddCoverage()
    {
        List<string> completeAreas =
        [
            ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Policies,
            ScanAreas.Logging, ScanAreas.EntraLogging, ScanAreas.Defender, ScanAreas.Sentinel, ScanAreas.LogTables,
            ScanAreas.Apps, ScanAreas.Principals, ScanAreas.DirectoryRoles,
            ScanAreas.EligibleDirectoryRoles, ScanAreas.ConditionalAccess,
        ];
        completeAreas.ForEach(area => _builder.AddCoverage(new ScanCoverage(area, ScanCoverage.Complete, "")));
    }

    private string AddResource(string groupID, string resourceType, string name, Action<CloudNode> addSettings)
    {
        string resourceID = $"{groupID}/providers/{resourceType}/{name}".ToLowerInvariant();
        CloudNode resource = new CloudNode(resourceID, NodeTypes.Resource, name, groupID)
            .With(SettingNames.ResourceType, resourceType)
            .With(SettingNames.Location, "westeurope");
        addSettings(resource);
        _builder.AddNode(resource);
        return resourceID;
    }

    private void AddPeering(string hubID, string groupID, string networkName)
    {
        string networkID = $"{groupID}/providers/{ResourceTypes.VirtualNetwork}/{networkName}";
        _builder.AddEdge(new CloudEdge(hubID, networkID, EdgeKinds.Peering, "connected to"));
        _builder.AddEdge(new CloudEdge(networkID, hubID, EdgeKinds.Peering, "connected to"));
    }

    private void AddUser(string key, string signInName, string userType)
    {
        _builder.AddNode(
            new CloudNode(CloudIDs.ForEntra(key), NodeTypes.User, signInName)
                .With(SettingNames.UserType, userType)
                .With(SettingNames.Enabled, "true")
        );
    }

    private void AddGroup(string key, string name)
    {
        _builder.AddNode(new CloudNode(CloudIDs.ForEntra(key), NodeTypes.Group, name));
    }

    private void AddApp(string name)
    {
        _builder.AddNode(
            new CloudNode(CloudIDs.ForEntra(name), NodeTypes.App, name).With(SettingNames.Enabled, "true")
        );
    }

    private void AddIdentity(string name, string resourceID)
    {
        _builder.AddNode(new CloudNode(CloudIDs.ForEntra(name), NodeTypes.ManagedIdentity, name));
        _builder.AddEdge(new CloudEdge(resourceID, CloudIDs.ForEntra(name), EdgeKinds.RunsAs, "runs as"));
    }

    private void AddCertificate(string appName, string certificate, string expiresOn)
    {
        AddCredential(appName, expiresOn, "2026-09-19", credential => credential
            .With(SettingNames.CredentialType, CredentialTypes.Certificate)
            .With(SettingNames.Certificate, certificate));
    }

    private void AddCredential(string appName, string? expiresOn, string? startsOn, Action<CloudNode> addSettings)
    {
        CloudNode credential = new CloudNode(CloudIDs.ForCredential(appName, "1"), NodeTypes.Credential, appName)
            .With(SettingNames.StartsOn, startsOn)
            .With(SettingNames.ExpiresOn, expiresOn);
        addSettings(credential);
        _builder.AddNode(credential);
        _builder.AddEdge(
            new CloudEdge(credential.ID, CloudIDs.ForEntra(appName), EdgeKinds.Credential, "signs in")
        );
    }

    private void AddPermission(string appName, string permission)
    {
        string permissionID = CloudIDs.ForGraphPermission(permission);
        _builder.AddNode(new CloudNode(permissionID, NodeTypes.GraphPermission, permission));
        _builder.AddEdge(
            new CloudEdge(CloudIDs.ForEntra(appName), permissionID, EdgeKinds.GraphPermission, "granted")
        );
    }

    private void AddLink(string fromKey, string toKey, string edgeKind, string label)
    {
        _builder.AddEdge(
            new CloudEdge(CloudIDs.ForEntra(fromKey), CloudIDs.ForEntra(toKey), edgeKind, label)
        );
    }

    private void AddAccessPolicy(string principalKey, string vaultID, string permissions)
    {
        _builder.AddEdge(
            new CloudEdge(CloudIDs.ForEntra(principalKey), vaultID, EdgeKinds.AccessPolicy, "access policy")
                .With(SettingNames.Permissions, permissions)
        );
    }

    private void Assign(string principalKey, string scopeID, string roleKey, string roleName, string state)
    {
        _builder.AddEdge(
            new CloudEdge(CloudIDs.ForEntra(principalKey), scopeID, EdgeKinds.Role, roleName, state, null)
                .With(SettingNames.RoleDefinitionID, "role:" + roleKey)
        );
    }

    private void AddLogSetting(string loggedID, string category)
    {
        _builder.AddNode(
            new CloudNode($"{loggedID.TrimEnd('/')}/diagnostic-setting/to-sentinel", NodeTypes.DiagnosticSetting,
                "to-sentinel", loggedID)
                .With(SettingNames.WorkspaceID, $"{SharedGroup}/providers/{ResourceTypes.LogWorkspace}/log-security")
                .WithList(SettingNames.Categories, [category])
        );
    }

    private void AddRule(string workspaceID, string name, bool isEnabled, string query)
    {
        _builder.AddNode(
            new CloudNode($"{workspaceID}/sentinel-rule/{name.ToLowerInvariant().Replace(' ', '-')}",
                NodeTypes.SentinelRule, name, workspaceID)
                .With(SettingNames.Kind, "Scheduled")
                .With(SettingNames.Enabled, isEnabled ? "true" : "false")
                .With(SettingNames.Severity, "High")
                .With(SettingNames.Query, query)
        );
    }

    private void AddDefender(string subscriptionID, List<string> plansOn)
    {
        List<string> allPlans =
        [
            "Arm", "KeyVaults", "SqlServers", "VirtualMachines", "AppServices", "Containers",
            "StorageAccounts", "CosmosDbs",
        ];
        foreach (string planName in allPlans)
        {
            _builder.AddNode(
                new CloudNode($"{subscriptionID}/defender/{planName.ToLowerInvariant()}", NodeTypes.DefenderPlan,
                    planName, subscriptionID)
                    .With(SettingNames.Tier, plansOn.Contains(planName) ? "Standard" : "Free")
            );
        }
    }
}
