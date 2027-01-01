using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Tests;

[TestClass]
public class AccessTests
{
    private const string Subscription = "/subscriptions/one";
    private const string ResourceGroup = Subscription + "/resourcegroups/rg";
    private const string Owner = "role:owner";
    private const string Contributor = "role:contributor";
    private const string Reader = "role:reader";
    private const string BlobReader = "role:blob-reader";

    private static readonly List<string> AccessAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Apps,
        ScanAreas.Principals, ScanAreas.DirectoryRoles, ScanAreas.EligibleDirectoryRoles,
    ];

    private readonly SnapshotBuilder _builder = new();

    public AccessTests()
    {
        _builder.AddNode(new CloudNode(Subscription, NodeTypes.Subscription, "sub"));
        _builder.AddNode(new CloudNode(ResourceGroup, NodeTypes.ResourceGroup, "rg", Subscription));
        AddRole(Owner, ["*"], []);
        _builder.AddNode(
            new CloudNode(Contributor, NodeTypes.RoleDefinition, "Contributor")
                .WithList(SettingNames.Actions, ["*"])
                .WithList(SettingNames.NotActions, ["microsoft.authorization/*/write"])
        );
        AddRole(Reader, ["*/read"], []);
        AddRole(BlobReader, [], ["microsoft.storage/storageaccounts/blobservices/containers/blobs/read"]);
        AccessAreas.ForEach(area => _builder.AddCoverage(new ScanCoverage(area, ScanCoverage.Complete, "")));
    }

    private void AddRole(string roleID, List<string> actions, List<string> dataActions)
    {
        _builder.AddNode(
            new CloudNode(roleID, NodeTypes.RoleDefinition, roleID.Split(':')[1])
                .WithList(SettingNames.Actions, actions)
                .WithList(SettingNames.DataActions, dataActions)
        );
    }

    private string AddResource(string resourceType, string name)
    {
        string resourceID = $"{ResourceGroup}/providers/{resourceType}/{name}";
        _builder.AddNode(
            new CloudNode(resourceID, NodeTypes.Resource, name, ResourceGroup)
                .With(SettingNames.ResourceType, resourceType)
                .With(SettingNames.RbacAuthorization, "true")
        );
        return resourceID;
    }

    private string AddPrincipal(string nodeType, string name)
    {
        string principalID = CloudIDs.ForEntra(name);
        _builder.AddNode(new CloudNode(principalID, nodeType, name));
        return principalID;
    }

    private CloudEdge Assign(string principalID, string roleID, string scopeID)
    {
        CloudEdge assignment = new CloudEdge(principalID, scopeID, EdgeKinds.Role, roleID.Split(':')[1])
            .With(SettingNames.RoleDefinitionID, roleID);
        _builder.AddEdge(assignment);
        return assignment;
    }

    private void Connect(string fromID, string toID, string edgeKind)
    {
        _builder.AddEdge(new CloudEdge(fromID, toID, edgeKind, edgeKind));
    }

    private string AddTenantAccess(string nodeType, string name, string holderID)
    {
        bool isRole = nodeType == NodeTypes.DirectoryRole;
        string nodeID = isRole ? CloudIDs.ForDirectoryRole(name) : CloudIDs.ForGraphPermission(name);
        _builder.AddNode(new CloudNode(nodeID, nodeType, name));
        Connect(holderID, nodeID, isRole ? EdgeKinds.DirectoryRole : EdgeKinds.GraphPermission);
        return nodeID;
    }

    private TenantGraph Finish()
    {
        return new TenantGraph(_builder.Build(new DateTimeOffset(2026, 10, 1, 0, 0, 0, TimeSpan.Zero)));
    }

    private AccessMapBuilder FinishMaps()
    {
        return new AccessMapBuilder(Finish());
    }

    // The permissions are those of Microsoft's built-in roles.
    [TestMethod]
    [DataRow(ResourceTypes.VirtualMachine, "", "microsoft.compute/virtualmachines/loginasadmin/action", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.VirtualMachine, "microsoft.compute/virtualmachines/runcommands/write", "", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.ScaleSet, "", "microsoft.compute/virtualmachines/loginasadmin/action", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.ScaleSet, "", "microsoft.compute/virtualmachines/login/action", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.ContainerRegistry, "microsoft.containerregistry/registries/pull/read", "", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.Kubernetes, "", "microsoft.containerservice/managedclusters/*", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.Kubernetes, "", "microsoft.containerservice/managedclusters/pods/read", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.CosmosDB, "microsoft.documentdb/databaseaccounts/readonlykeys/action", "", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.ServiceBus, "", "microsoft.servicebus/*/receive/action", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.ServiceBus, "", "microsoft.servicebus/*/send/action", AccessLevel.Change)]
    [DataRow(ResourceTypes.EventHub, "", "microsoft.eventhub/*/receive/action", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.StorageAccount, "", "microsoft.storage/storageaccounts/queueservices/queues/messages/read", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.StorageAccount, "", "microsoft.storage/storageaccounts/tableservices/tables/entities/read", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.StorageAccount, "", "microsoft.storage/storageaccounts/fileservices/fileshares/files/read", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.StorageAccount, "", "microsoft.storage/storageaccounts/somethingnew/read", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.KeyVault, "", "microsoft.keyvault/vaults/keys/*", AccessLevel.ReadData)]
    [DataRow(ResourceTypes.KeyVault, "microsoft.keyvault/vaults/*/read", "microsoft.keyvault/vaults/secrets/readmetadata/action", AccessLevel.None)]
    [DataRow(ResourceTypes.SqlServer, "microsoft.sql/servers/*", "", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.Redis, "microsoft.cache/redis/*", "", AccessLevel.TakeOver)]
    [DataRow(ResourceTypes.WebApp, "microsoft.web/sites/*", "", AccessLevel.TakeOver)]
    public void GetKnowsWhatBuiltInRolesOpenTest(string resourceType, string action, string dataAction, AccessLevel expected)
    {
        AddRole("role:tested", action == "" ? [] : [action], dataAction == "" ? [] : [dataAction]);
        string resourceID = AddResource(resourceType, "target");
        TenantGraph graph = Finish();

        Assert.AreEqual(expected, RolePower.Get(graph.Find("role:tested"), graph.Find(resourceID)!).Level);
    }

    [TestMethod]
    public void RolesOnOneContainerShowOnTheStorageAccountTest()
    {
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        string personID = AddPrincipal(NodeTypes.User, "mia");
        Assign(personID, BlobReader, storageID + "/blobservices/default/containers/reports");
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual("mia reaches 1 resource that holds data or secrets.", maps.BuildReachOf(personID).Summary);
        AccessMap routes = maps.BuildRoutesTo(storageID);
        Assert.AreEqual("1 way into st, used by 1 person and 0 apps and identities.", routes.Summary);
        Assert.AreEqual("reads files, in part of it", routes.Links.Single(link => link.ToKey == storageID && link.FromKey != CloudIDs.Internet).Label);
    }

    [TestMethod]
    public void ContributorOnOneContainerCannotReadTheAccountKeysTest()
    {
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        TenantGraph graph = Finish();

        RolePower power = RolePower.GetInside(
            graph.Find(Contributor),
            graph.Find(storageID)!,
            storageID + "/blobservices/default/containers/reports"
        );

        Assert.AreEqual(AccessLevel.Change, power.Level);
    }

    [TestMethod]
    public void AReaderReachesNoDataTest()
    {
        AddResource(ResourceTypes.KeyVault, "kv");
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv2");
        string personID = AddPrincipal(NodeTypes.User, "mia");
        Assign(personID, Reader, vaultID);

        Assert.AreEqual("mia reaches no data stores or vaults.", FinishMaps().BuildReachOf(personID).Summary);
    }

    [TestMethod]
    public void AGlobalAdministratorInManyGroupsStillTakesOverTheTenantTest()
    {
        string personID = AddPrincipal(NodeTypes.User, "mia");
        for (int number = 0; number < 60; number++)
        {
            string groupID = AddPrincipal(NodeTypes.Group, $"group-{number:00}");
            Connect(personID, groupID, EdgeKinds.Member);
            Assign(groupID, Reader, ResourceGroup);
        }
        AddTenantAccess(NodeTypes.DirectoryRole, "Global Administrator", personID);

        AccessMap map = FinishMaps().BuildReachOf(personID);

        Assert.AreEqual("mia can take over the whole tenant.", map.Summary);
        Assert.IsTrue(map.Boxes.Any(box => box.Key == CloudIDs.EveryApp), "The important route must be drawn.");
        Assert.IsGreaterThan(0, map.HiddenCount);
    }

    [TestMethod]
    public void DeeplyNestedGroupsAreCountedTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string personID = AddPrincipal(NodeTypes.User, "mia");
        string memberID = personID;
        for (int number = 0; number < 15; number++)
        {
            string groupID = AddPrincipal(NodeTypes.Group, $"group-{number:00}");
            Connect(memberID, groupID, EdgeKinds.Member);
            memberID = groupID;
        }
        Assign(memberID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        AccessMap reach = maps.BuildReachOf(personID);

        Assert.AreEqual("mia reaches 1 resource that holds data or secrets.", reach.Summary);
        Assert.IsGreaterThan(0, reach.HiddenCount);
        StringAssert.Contains(maps.BuildRoutesTo(vaultID).Summary, "used by 1 person");
    }

    [TestMethod]
    public void SummariesCountWhatIsNotDrawnTest()
    {
        string personID = AddPrincipal(NodeTypes.User, "mia");
        string groupID = AddPrincipal(NodeTypes.Group, "everyone");
        for (int number = 0; number < 60; number++)
        {
            AddResource(ResourceTypes.KeyVault, $"kv-{number:00}");
            Connect(AddPrincipal(NodeTypes.User, $"person-{number:00}"), groupID, EdgeKinds.Member);
        }
        Assign(personID, Owner, Subscription);
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv-shared");
        Assign(groupID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual("mia reaches 61 resources that hold data or secrets.", maps.BuildReachOf(personID).Summary);
        AccessMap routes = maps.BuildRoutesTo(vaultID);
        Assert.AreEqual("2 ways into kv-shared, used by 61 people and 0 apps and identities.", routes.Summary);
        Assert.IsGreaterThan(0, routes.HiddenCount);
    }

    [TestMethod]
    public void TenantAdminsShowInTheRoutesToEveryResourceTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string personID = AddPrincipal(NodeTypes.User, "mia");
        AddTenantAccess(NodeTypes.DirectoryRole, "Global Administrator", personID);

        AccessMap routes = FinishMaps().BuildRoutesTo(vaultID);

        StringAssert.Contains(routes.Summary, "Admin roles over the whole tenant let in 1 person and 0 apps and identities more.");
        Assert.IsTrue(routes.Boxes.Any(box => box.Key == CloudIDs.EveryApp));
    }

    [TestMethod]
    public void WhoeverManagesGroupsReachesWhatTheirGroupsHaveTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string personID = AddPrincipal(NodeTypes.User, "mia");
        string groupID = AddPrincipal(NodeTypes.Group, "platform");
        Assign(groupID, Owner, Subscription);
        AddTenantAccess(NodeTypes.DirectoryRole, "Groups Administrator", personID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual("mia reaches 1 resource that holds data or secrets.", maps.BuildReachOf(personID).Summary);
        StringAssert.Contains(maps.BuildRoutesTo(vaultID).Summary, "let in 1 person");
    }

    [TestMethod]
    public void WhoeverManagesGroupsCannotJoinProtectedOnesTest()
    {
        string appID = AddPrincipal(NodeTypes.App, "sync");
        string groupID = AddPrincipal(NodeTypes.Group, "admins");
        AddTenantAccess(NodeTypes.DirectoryRole, "Global Administrator", groupID);
        AddTenantAccess(NodeTypes.GraphPermission, "Group.ReadWrite.All", appID);

        Assert.IsFalse(FinishMaps().CanTakeOverTenant(appID));
    }

    [TestMethod]
    public void WhoeverControlsAMachineOnTheWayIsListedTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string machineID = AddResource(ResourceTypes.VirtualMachine, "vm");
        string identityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-vm");
        string personID = AddPrincipal(NodeTypes.User, "bob");
        Connect(machineID, identityID, EdgeKinds.RunsAs);
        Assign(identityID, Owner, vaultID);
        Assign(personID, Contributor, machineID);

        AccessMap routes = FinishMaps().BuildRoutesTo(vaultID);

        Assert.AreEqual("1 way into kv, used by 1 person and 1 app or identity.", routes.Summary);
        Assert.IsTrue(routes.Boxes.Any(box => box.Key == personID));
    }

    [TestMethod]
    public void AConditionalRoleIsNotCalledFullControlTest()
    {
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        AddRole("role:assigner", ["microsoft.authorization/roleassignments/write"], []);
        string personID = AddPrincipal(NodeTypes.User, "mia");
        Assign(personID, "role:assigner", Subscription).With(SettingNames.Condition, "only some roles");
        TenantReport report = new(_builder.Build(DateTimeOffset.UnixEpoch), null, []);

        MapLink link = report.Maps.BuildRoutesTo(storageID).Links.Single(link => link.ToKey == storageID && link.FromKey != CloudIDs.Internet);

        Assert.AreEqual("can give out some roles", link.Label);
        Assert.IsFalse(report.Findings.Any(finding => finding.Key.StartsWith("role-standing-admin")));
    }

    [TestMethod]
    public void UnreadAccessIsMentionedTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        _builder.AddCoverage(new ScanCoverage(ScanAreas.AzureRoles, ScanCoverage.Partial, "1 of 2"));

        StringAssert.Contains(FinishMaps().BuildRoutesTo(vaultID).Summary, "Some access couldn’t be read");
    }

    [TestMethod]
    public void RunFindsAdminRolesOfGroupsAndManagedIdentitiesTest()
    {
        string guestID = CloudIDs.ForEntra("guest");
        _builder.AddNode(
            new CloudNode(guestID, NodeTypes.User, "guest").With(SettingNames.UserType, "Guest")
        );
        string innerGroupID = AddPrincipal(NodeTypes.Group, "inner");
        string outerGroupID = AddPrincipal(NodeTypes.Group, "outer");
        Connect(guestID, innerGroupID, EdgeKinds.Member);
        Connect(innerGroupID, outerGroupID, EdgeKinds.Member);
        Assign(outerGroupID, Owner, Subscription);
        string identityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-deploy");
        Assign(identityID, Owner, Subscription);
        AddTenantAccess(NodeTypes.GraphPermission, "RoleManagement.ReadWrite.Directory", identityID);

        List<string> titles = new TenantReport(_builder.Build(DateTimeOffset.UnixEpoch), null, [])
            .Findings.Select(finding => finding.Title)
            .ToList();

        CollectionAssert.IsSubsetOf(
            new List<string>
            {
                "Guests are owner of sub through outer",
                "The managed identity id-deploy is owner of sub",
                "id-deploy can take over the tenant",
            },
            titles
        );
    }

    [TestMethod]
    [DataRow("microsoft.keyvault/vaults/deploy/action", "true", AccessLevel.ReadData)]
    [DataRow("microsoft.keyvault/vaults/deploy/action", "false", AccessLevel.None)]
    [DataRow("microsoft.keyvault/vaults/*", "false", AccessLevel.ReadData)]
    [DataRow("microsoft.keyvault/vaults/write", "true", AccessLevel.Change)]
    public void DeploymentsCanReadVaultSecretsTest(string action, string allowsDeployments, AccessLevel expected)
    {
        AddRole("role:tested", [action], []);
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        TenantGraph graph = Finish();
        CloudNode vault = graph.Find(vaultID)!.With(SettingNames.TemplateDeployment, allowsDeployments);

        Assert.AreEqual(expected, RolePower.Get(graph.Find("role:tested"), vault).Level);
    }

    [TestMethod]
    [DataRow("true", AccessLevel.None)]
    [DataRow("false", AccessLevel.TakeOver)]
    public void ClusterUsersAreAdminsWithoutEntraSignInTest(string hasEntraSignIn, AccessLevel expected)
    {
        AddRole("role:tested", ["microsoft.containerservice/managedclusters/listclusterusercredential/action"], []);
        string clusterID = AddResource(ResourceTypes.Kubernetes, "aks");
        TenantGraph graph = Finish();
        CloudNode cluster = graph.Find(clusterID)!.With(SettingNames.EntraSignIn, hasEntraSignIn);

        Assert.AreEqual(expected, RolePower.Get(graph.Find("role:tested"), cluster).Level);
    }

    [TestMethod]
    public void AReaderCanReadTheReadOnlyKeysOfCosmosTest()
    {
        string cosmosID = AddResource(ResourceTypes.CosmosDB, "cosmos");
        TenantGraph graph = Finish();

        Assert.AreEqual(AccessLevel.ReadData, RolePower.Get(graph.Find(Reader), graph.Find(cosmosID)!).Level);
    }

    [TestMethod]
    public void AnOpenNetworkDoesNotHideATakeoverTest()
    {
        string publicIPID = AddResource(ResourceTypes.PublicIPAddress, "pip");
        string interfaceID = AddResource(ResourceTypes.NetworkInterface, "nic");
        string ruleSetID = AddResource(ResourceTypes.NetworkSecurityGroup, "nsg");
        string machineID = AddResource(ResourceTypes.VirtualMachine, "vm");
        string clusterID = AddResource(ResourceTypes.Kubernetes, "aks");
        string networkID = AddResource(ResourceTypes.VirtualNetwork, "vnet");
        _builder.AddNode(
            MakeNode(networkID, ResourceTypes.VirtualNetwork)
                .WithList(SettingNames.SubnetsWithoutRules, ["servers"])
        );
        InboundRule openSsh = new(100, true, "tcp", ["*"], ["22"], "ssh", ["*"]);
        _builder.AddNode(
            MakeNode(publicIPID, ResourceTypes.PublicIPAddress)
                .With(SettingNames.PublicIPAddress, "192.0.2.4")
                .With(SettingNames.Tier, "Standard")
        );
        _builder.AddNode(
            MakeNode(ruleSetID, ResourceTypes.NetworkSecurityGroup)
                .WithList(SettingNames.InboundRules, [openSsh.ToText()])
        );
        _builder.AddNode(
            MakeNode(interfaceID, ResourceTypes.NetworkInterface)
                .With(SettingNames.SubnetID, networkID + "/subnets/servers")
                .With(SettingNames.NetworkSecurityGroup, ruleSetID)
                .WithList(ResourceMapper.PublicIPsList, [publicIPID])
                .WithList(NetworkExposureFinder.PrivateIPsList, ["10.0.0.4"])
        );
        _builder.AddNode(
            MakeNode(machineID, ResourceTypes.VirtualMachine)
                .WithList(ResourceMapper.NetworkInterfacesList, [interfaceID])
        );
        string machineIdentityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-vm");
        string clusterIdentityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-aks");
        Connect(machineID, machineIdentityID, EdgeKinds.RunsAs);
        Connect(clusterID, clusterIdentityID, EdgeKinds.RunsAs);
        Assign(machineIdentityID, Contributor, clusterID);
        AddTenantAccess(NodeTypes.GraphPermission, "RoleManagement.ReadWrite.Directory", clusterIdentityID);

        AccessMap reach = FinishMaps().BuildReachOf(CloudIDs.Internet);

        MapLink openCluster = reach.Links.Single(link => link.FromKey == CloudIDs.Internet && link.ToKey == clusterID);
        Assert.AreEqual(AccessLevel.None, openCluster.Level);
        Assert.AreEqual("The internet can take over the whole tenant.", reach.Summary);
    }

    private static CloudNode MakeNode(string resourceID, string resourceType)
    {
        return new CloudNode(resourceID, NodeTypes.Resource, resourceID.Split('/')[^1], ResourceGroup)
            .With(SettingNames.ResourceType, resourceType);
    }

    [TestMethod]
    public void ReadingFilesIsNotActingAsTheStorageAccountTest()
    {
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        string identityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-st");
        string personID = AddPrincipal(NodeTypes.User, "eve");
        Connect(storageID, identityID, EdgeKinds.RunsAs);
        AddTenantAccess(NodeTypes.GraphPermission, "Application.ReadWrite.All", identityID);
        Assign(personID, BlobReader, storageID);
        AccessMapBuilder maps = FinishMaps();

        Assert.IsFalse(maps.CanTakeOverTenant(personID));
        Assert.AreEqual("eve reaches 1 resource that holds data or secrets.", maps.BuildReachOf(personID).Summary);
    }

    [TestMethod]
    [DataRow("microsoft.compute/virtualmachinescalesets")]
    [DataRow("microsoft.automation/automationaccounts")]
    [DataRow("microsoft.app/containerapps")]
    [DataRow("microsoft.logic/workflows")]
    [DataRow("microsoft.web/sites/slots")]
    [DataRow("microsoft.somethingnew/things")]
    public void WhoeverControlsAnythingThatRunsCodeIsListedTest(string resourceType)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string runnerID = AddResource(resourceType, "runner");
        string identityID = AddPrincipal(NodeTypes.ManagedIdentity, "id-runner");
        string personID = AddPrincipal(NodeTypes.User, "bob");
        Connect(runnerID, identityID, EdgeKinds.RunsAs);
        Assign(identityID, Owner, vaultID);
        Assign(personID, Contributor, runnerID);

        Assert.AreEqual(
            "1 way into kv, used by 1 person and 1 app or identity.",
            FinishMaps().BuildRoutesTo(vaultID).Summary
        );
    }

    [TestMethod]
    public void WhoeverResetsPasswordsReachesWhatOrdinaryPeopleHaveTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string helpdeskID = AddPrincipal(NodeTypes.User, "helpdesk");
        string personID = AddPrincipal(NodeTypes.User, "owner");
        string adminID = AddPrincipal(NodeTypes.User, "admin");
        AddTenantAccess(NodeTypes.DirectoryRole, "Helpdesk Administrator", helpdeskID);
        AddTenantAccess(NodeTypes.DirectoryRole, "Global Administrator", adminID);
        Assign(personID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual("helpdesk reaches 1 resource that holds data or secrets.", maps.BuildReachOf(helpdeskID).Summary);
        Assert.IsFalse(maps.CanTakeOverTenant(helpdeskID));
        AccessMap routes = maps.BuildRoutesTo(vaultID);
        Assert.IsTrue(routes.Boxes.Any(box => box.Key == AccessWalker.OrdinaryUsers));
        // The helpdesk person and the Global Administrator.
        StringAssert.Contains(routes.Summary, "let in 2 people and 0 apps and identities more.");
    }

    // From the table "Who can reset passwords" on Microsoft Learn.
    [TestMethod]
    [DataRow("Helpdesk Administrator", "Reports Reader", true)]
    [DataRow("Helpdesk Administrator", "Directory Readers", true)]
    [DataRow("Helpdesk Administrator", "Helpdesk Administrator", true)]
    [DataRow("Helpdesk Administrator", "User Administrator", false)]
    [DataRow("Helpdesk Administrator", "Global Administrator", false)]
    [DataRow("Password Administrator", "Guest Inviter", true)]
    [DataRow("Password Administrator", "Reports Reader", false)]
    [DataRow("Authentication Administrator", "Authentication Administrator", true)]
    [DataRow("Authentication Administrator", "Helpdesk Administrator", false)]
    [DataRow("User Administrator", "Groups Administrator", true)]
    [DataRow("User Administrator", "Exchange Administrator", false)]
    [DataRow("Security Operator", "Reports Reader", false)]
    [DataRow("Entra SOC Identity Responder", "Helpdesk Administrator", false)]
    public void WhoeverResetsPasswordsReachesHoldersOfHarmlessRolesTest(string resettingRole, string heldRole, bool expected)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string resetterID = AddPrincipal(NodeTypes.User, "resetter");
        string personID = AddPrincipal(NodeTypes.User, "person");
        string resettingRoleID = AddTenantAccess(NodeTypes.DirectoryRole, resettingRole, resetterID);
        if (heldRole == resettingRole)
        {
            Connect(personID, resettingRoleID, EdgeKinds.DirectoryRole);
        }
        else
        {
            AddTenantAccess(NodeTypes.DirectoryRole, heldRole, personID);
        }
        Assign(personID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual(expected, maps.BuildReachOf(resetterID).Boxes.Any(box => box.Key == vaultID));
        StringAssert.Contains(
            maps.BuildRoutesTo(personID).Summary,
            expected && heldRole is not ("Directory Readers" or "Guest Inviter") ? "1 way into person" : "Nothing we scanned leads to person"
        );
    }

    [TestMethod]
    [DataRow("Helpdesk Administrator", CloudEdge.ActiveState, false)]
    [DataRow("Helpdesk Administrator", CloudEdge.EligibleState, true)]
    [DataRow("Security Operator", CloudEdge.EligibleState, true)]
    [DataRow("Entra SOC Identity Responder", null, true)]
    public void OnlyAnActiveAdminRoleProtectsThePasswordTest(string resettingRole, string? adminRoleState, bool expected)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string resetterID = AddPrincipal(NodeTypes.User, "resetter");
        string personID = AddPrincipal(NodeTypes.User, "person");
        AddTenantAccess(NodeTypes.DirectoryRole, resettingRole, resetterID);
        if (adminRoleState != null)
        {
            string adminRoleID = AddTenantAccess(NodeTypes.DirectoryRole, "Global Administrator", AddPrincipal(NodeTypes.User, "admin"));
            _builder.AddEdge(new CloudEdge(personID, adminRoleID, EdgeKinds.DirectoryRole, "Global Administrator", adminRoleState, null));
        }
        Assign(personID, Owner, vaultID);

        Assert.AreEqual(expected, FinishMaps().BuildReachOf(resetterID).Boxes.Any(box => box.Key == vaultID));
    }

    [TestMethod]
    public void OwnersOfProtectedGroupsKeepTheirPasswordTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string helpdeskID = AddPrincipal(NodeTypes.User, "helpdesk");
        string ownerID = AddPrincipal(NodeTypes.User, "owner");
        string groupID = CloudIDs.ForEntra("admins");
        _builder.AddNode(new CloudNode(groupID, NodeTypes.Group, "admins").With(SettingNames.RoleAssignable, "true"));
        Connect(ownerID, groupID, EdgeKinds.Owner);
        AddTenantAccess(NodeTypes.DirectoryRole, "Helpdesk Administrator", helpdeskID);
        Assign(ownerID, Owner, vaultID);

        Assert.AreEqual("helpdesk reaches no data stores or vaults.", FinishMaps().BuildReachOf(helpdeskID).Summary);
    }

    [TestMethod]
    [DataRow("Directory.ReadWrite.All")]
    [DataRow("Domain.ReadWrite.All")]
    [DataRow("Domain-InternalFederation.ReadWrite.All")]
    [DataRow("EntitlementManagement.ReadWrite.All")]
    [DataRow("UserAuthMethod-TAP.ReadWrite.All")]
    [DataRow("UserAuthMethod-Passkey.ReadWrite.All")]
    [DataRow("UserAuthMethod-QR.ReadWrite.All")]
    public void PermissionsOverAppsOrDomainsTakeOverTheTenantTest(string permission)
    {
        string appID = AddPrincipal(NodeTypes.App, "app");
        AddTenantAccess(NodeTypes.GraphPermission, permission, appID);
        TenantGraph graph = Finish();

        Assert.IsTrue(new AccessMapBuilder(graph).CanTakeOverTenant(appID));
        Assert.IsTrue(CheckRunner.Run(graph, []).Any(finding => finding.Title == "app can take over the tenant"));
    }

    [TestMethod]
    [DataRow("microsoft.directory/applications/credentials/update", CloudIDs.EveryApp)]
    [DataRow("microsoft.directory/applications.myOrganization/owners/update", CloudIDs.EveryApp)]
    [DataRow("microsoft.directory/servicePrincipals/allProperties/allTasks", CloudIDs.EveryApp)]
    [DataRow("microsoft.directory/groups/members/update", AccessWalker.OrdinaryGroups)]
    [DataRow("microsoft.directory/groups.security/members/update", AccessWalker.OrdinaryGroups)]
    [DataRow("microsoft.directory/groups.security/dynamicMembershipRule/update", AccessWalker.OrdinaryGroups)]
    [DataRow("microsoft.directory/servicePrincipals/managePermissionGrantsForAll.microsoft-company-admin", CloudIDs.EveryApp)]
    [DataRow("microsoft.directory/servicePrincipals/managePermissionGrantsForAll.our-own-policy", CloudIDs.EveryApp)]
    [DataRow("microsoft.directory/servicePrincipals/managePermissionGrantsForAll.microsoft-application-admin", null)]
    [DataRow("microsoft.directory/servicePrincipals/managePermissionGrantsForSelf.microsoft-company-admin", null)]
    [DataRow("microsoft.directory/users/password/update", AccessWalker.OrdinaryUsers)]
    [DataRow("microsoft.directory/applications/standard/read", null)]
    [DataRow("microsoft.directory/applicationPolicies/owners/update", null)]
    public void CustomEntraRolesCountByWhatTheyAllowTest(string action, string? expectedKey)
    {
        string holderID = AddPrincipal(NodeTypes.User, "holder");
        string roleID = CloudIDs.ForDirectoryRole("custom");
        string limitedRoleID = CloudIDs.ForLimitedDirectoryRole(roleID, "/administrativeUnits/one");
        string limitedHolderID = AddPrincipal(NodeTypes.User, "limited");
        foreach (string directoryRoleID in new List<string> { roleID, limitedRoleID })
        {
            _builder.AddNode(
                new CloudNode(directoryRoleID, NodeTypes.DirectoryRole, "Our own role")
                    .With(SettingNames.CustomRole, "true")
                    .With(SettingNames.DirectoryScope, directoryRoleID == roleID ? null : "/administrativeUnits/one")
                    .WithList(SettingNames.Actions, [action])
            );
        }
        Connect(holderID, roleID, EdgeKinds.DirectoryRole);
        Connect(limitedHolderID, limitedRoleID, EdgeKinds.DirectoryRole);
        AccessMapBuilder maps = FinishMaps();

        List<string> tenantWideKeys = [CloudIDs.EveryApp, AccessWalker.OrdinaryGroups, AccessWalker.OrdinaryUsers];
        Assert.AreEqual(expectedKey, maps.BuildReachOf(holderID).Boxes.Select(box => box.Key).FirstOrDefault(tenantWideKeys.Contains));
        Assert.IsNull(maps.BuildReachOf(limitedHolderID).Boxes.Find(box => tenantWideKeys.Contains(box.Key)));
    }

    [TestMethod]
    [DataRow("microsoft.directory/groups/members/update", "false", true)]
    [DataRow("microsoft.directory/groups/members/update", "true", false)]
    [DataRow("microsoft.directory/groups/basic/update", "false", false)]
    public void ARoleOverOneGroupLeadsToThatGroupTest(string action, string isProtected, bool expected)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string holderID = AddPrincipal(NodeTypes.User, "holder");
        string groupID = CloudIDs.ForEntra("team");
        _builder.AddNode(new CloudNode(groupID, NodeTypes.Group, "team").With(SettingNames.RoleAssignable, isProtected));
        string roleID = CloudIDs.ForLimitedDirectoryRole(CloudIDs.ForDirectoryRole("role"), "/team");
        _builder.AddNode(
            new CloudNode(roleID, NodeTypes.DirectoryRole, "Our own role, limited scope")
                .With(SettingNames.DirectoryScope, "/team")
                .With(SettingNames.ScopedGroup, groupID)
                .With(SettingNames.CustomRole, "true")
                .WithList(SettingNames.Actions, [action])
        );
        Connect(holderID, roleID, EdgeKinds.DirectoryRole);
        Assign(groupID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual(expected, maps.BuildReachOf(holderID).Boxes.Any(box => box.Key == vaultID));
        Assert.AreEqual(expected, maps.BuildRoutesTo(vaultID).Boxes.Any(box => box.Key == holderID));
    }

    [TestMethod]
    [DataRow(ResourceTypes.SqlServer, null, "The internet can't reach anything we scanned. 1 resource may also be open, because not all network rules were read.")]
    [DataRow(ResourceTypes.SqlServer, "Deny", "The internet can't reach anything we scanned.")]
    [DataRow(ResourceTypes.WebApp, null, "The internet can't reach anything we scanned. 1 resource may also be open, because not all network rules were read.")]
    [DataRow(ResourceTypes.WebApp, "Allow", "The internet can't reach anything we scanned. That leaves out 1 web app that is open to everyone, as most are meant to be.")]
    public void TheInternetMapMentionsWhatItDoesNotDrawTest(string resourceType, string? defaultAction, string expected)
    {
        string serverID = AddResource(resourceType, "sql");
        _builder.AddNode(
            new CloudNode(serverID, NodeTypes.Resource, "sql")
                .With(SettingNames.ResourceType, resourceType)
                .With(SettingNames.PublicNetworkAccess, "Enabled")
                .With(SettingNames.DefaultAction, defaultAction)
        );
        AccessAreas.ForEach(area => _builder.AddCoverage(new ScanCoverage(area, ScanCoverage.Complete, "")));

        Assert.AreEqual(expected, FinishMaps().BuildReachOf(CloudIDs.Internet).Summary);
    }

    [TestMethod]
    [DataRow("Application Administrator, limited scope", null, true)]
    [DataRow("Cloud Application Administrator, limited scope", null, true)]
    [DataRow("Our own role, limited scope", "microsoft.directory/applications/credentials/update", true)]
    [DataRow("Our own role, limited scope", "microsoft.directory/applications/standard/read", false)]
    [DataRow("Reports Reader, limited scope", null, false)]
    public void ARoleOverOneAppLeadsToThatAppTest(string roleName, string? customAction, bool expected)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string holderID = AddPrincipal(NodeTypes.User, "holder");
        string appID = AddPrincipal(NodeTypes.App, "app");
        string roleID = CloudIDs.ForLimitedDirectoryRole(CloudIDs.ForDirectoryRole("role"), "/app");
        _builder.AddNode(
            new CloudNode(roleID, NodeTypes.DirectoryRole, roleName)
                .With(SettingNames.DirectoryScope, "/app")
                .With(SettingNames.ScopedApp, appID)
                .With(SettingNames.CustomRole, customAction == null ? "false" : "true")
                .WithList(SettingNames.Actions, customAction == null ? [] : [customAction])
        );
        Connect(holderID, roleID, EdgeKinds.DirectoryRole);
        Assign(appID, Owner, vaultID);
        AccessMapBuilder maps = FinishMaps();

        Assert.AreEqual(expected, maps.BuildReachOf(holderID).Boxes.Any(box => box.Key == vaultID));
        Assert.AreEqual(expected, maps.BuildRoutesTo(vaultID).Boxes.Any(box => box.Key == holderID));
        Assert.IsFalse(maps.CanTakeOverTenant(holderID));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void ARoleOnADatabaseLeadsToItsServerTest(bool hasOwnIdentity)
    {
        string serverID = AddResource(ResourceTypes.SqlServer, "sql");
        string databaseID = serverID + "/databases/payroll";
        _builder.AddNode(
            new CloudNode(databaseID, NodeTypes.Resource, "payroll", serverID)
                .With(SettingNames.ResourceType, "microsoft.sql/servers/databases")
        );
        if (hasOwnIdentity)
        {
            Connect(databaseID, AddPrincipal(NodeTypes.ManagedIdentity, "payroll-identity"), EdgeKinds.RunsAs);
        }
        AddRole("role:database", ["microsoft.sql/servers/databases/*"], []);
        string personID = AddPrincipal(NodeTypes.User, "person");
        Assign(personID, "role:database", databaseID);
        AccessMapBuilder maps = FinishMaps();

        Assert.IsTrue(maps.BuildRoutesTo(serverID).Boxes.Any(box => box.Key == personID));
        Assert.IsTrue(maps.BuildReachOf(personID).Boxes.Any(box => box.Key == serverID));
    }

    [TestMethod]
    [DataRow(ScanCoverage.Denied)]
    [DataRow(ScanCoverage.Partial)]
    [DataRow(null)]
    public void MapsSayWhenAnAreaWasNotReadTest(string? state)
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        const string warning = "Some access couldn’t be read, so there may be more. See Scan coverage.";
        Snapshot snapshot = Finish().Snapshot;
        StringAssert.DoesNotMatch(
            new AccessMapBuilder(new TenantGraph(snapshot)).BuildRoutesTo(vaultID).Summary,
            new System.Text.RegularExpressions.Regex("couldn’t be read")
        );

        foreach (string area in AccessAreas)
        {
            List<ScanCoverage> coverage = snapshot.Coverage.Where(coverage => coverage.Area != area).ToList();
            if (state != null)
            {
                coverage.Add(new ScanCoverage(area, state, ""));
            }
            Snapshot incomplete = new(
                snapshot.Schema, snapshot.ScannedAt, snapshot.TenantID, snapshot.TenantName, snapshot.IsRedacted,
                coverage, snapshot.Nodes, snapshot.Edges
            );
            StringAssert.Contains(new AccessMapBuilder(new TenantGraph(incomplete)).BuildRoutesTo(vaultID).Summary, warning, area);
        }
    }

    [TestMethod]
    public void RoleNamesMayHoldAnyCharacterTest()
    {
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        AddRole("role:Ops | Deploy", ["microsoft.authorization/roleassignments/write"], []);
        string personID = AddPrincipal(NodeTypes.User, "mia");
        Assign(personID, "role:Ops | Deploy", storageID).With(SettingNames.Condition, "only some roles");

        AccessMap reach = FinishMaps().BuildReachOf(personID);

        Assert.AreEqual("can give out some roles", reach.Links.Single(link => link.ToKey == storageID).Label);
    }

    [TestMethod]
    public void ADeletedIdentityIsCountedTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        Assign(AddPrincipal(NodeTypes.UnknownPrincipal, "gone"), Owner, vaultID);

        StringAssert.Contains(FinishMaps().BuildRoutesTo(vaultID).Summary, "1 deleted identity");
    }

    [TestMethod]
    [DataRow("Privileged Role Administrator", true)]
    [DataRow("Application Administrator", true)]
    [DataRow("Cloud Application Administrator", true)]
    [DataRow("Partner Tier1 Support", true)]
    [DataRow("Security Administrator", true)]
    [DataRow("User Administrator", false)]
    [DataRow("Reports Reader", false)]
    public void TakeoverRolesAreKnownTest(string roleName, bool expected)
    {
        string personID = AddPrincipal(NodeTypes.User, "mia");
        AddTenantAccess(NodeTypes.DirectoryRole, roleName, personID);

        Assert.AreEqual(expected, FinishMaps().CanTakeOverTenant(personID));
    }

    [TestMethod]
    public void ExcludedDataActionsAreRespectedTest()
    {
        const string everyBlob = "microsoft.storage/storageaccounts/blobservices/containers/blobs/*";
        _builder.AddNode(
            new CloudNode("role:tested", NodeTypes.RoleDefinition, "tested")
                .WithList(SettingNames.DataActions, [everyBlob])
                .WithList(SettingNames.NotDataActions, [everyBlob])
        );
        string storageID = AddResource(ResourceTypes.StorageAccount, "st");
        TenantGraph graph = Finish();

        Assert.AreEqual(AccessLevel.None, RolePower.Get(graph.Find("role:tested"), graph.Find(storageID)!).Level);
    }

    [TestMethod]
    public void APartnerGroupIsShownAsOutsideAccessTest()
    {
        string vaultID = AddResource(ResourceTypes.KeyVault, "kv");
        string groupID = CloudIDs.ForEntra("partner");
        _builder.AddNode(
            new CloudNode(groupID, NodeTypes.Group, "partner").With(SettingNames.State, EntraCollector.ForeignState)
        );
        Assign(groupID, Owner, vaultID);

        MapBox box = FinishMaps().BuildRoutesTo(vaultID).Boxes.Single(box => box.Key == groupID);

        Assert.AreEqual("group of a partner company", box.Subtitle);
        Assert.AreEqual(BoxTone.Risky, box.Tone);
    }
}
