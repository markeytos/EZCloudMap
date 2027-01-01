using System.Net;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class TenantScannerTests
{
    private static readonly DateTimeOffset ScanTime = new(2026, 12, 31, 10, 0, 0, TimeSpan.Zero);

    private static async Task<Snapshot> ScanAsync(FakeAzureReader reader)
    {
        return await new TenantScanner(reader, new FakeTimeProvider(ScanTime)).ScanAsync(
            _ => { },
            CancellationToken.None
        );
    }

    [TestMethod]
    public async Task ScanReadsTheWholeTenantTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        Assert.AreEqual("Tiny", snapshot.TenantName);
        Assert.AreEqual(ScanTime, snapshot.ScannedAt);
        CollectionAssert.AreEqual(
            new List<string>(),
            snapshot.Coverage.Where(coverage => coverage.State != ScanCoverage.Complete).Select(coverage => coverage.Area).ToList()
        );
        CloudNode vault = snapshot.Nodes.Single(node => node.ID == FakeTenant.VaultID);
        Assert.AreEqual("KV1", vault.Name);
        CollectionAssert.AreEqual(new List<string> { "198.51.100.4/32" }, vault.GetList(SettingNames.AllowedIPRanges));
    }

    [TestMethod]
    public async Task ScanMergesTheSameRoleFromBothApisTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        List<CloudEdge> groupRoles = snapshot.Edges
            .Where(edge => edge.Kind == EdgeKinds.Role && edge.From == "entra:group1")
            .ToList();
        Assert.HasCount(1, groupRoles);
        Assert.AreEqual("Owner", groupRoles[0].Label);
        Assert.AreEqual(FakeTenant.SubscriptionID, groupRoles[0].To);
    }

    [TestMethod]
    public async Task ScanFollowsNestedGroupsAndAppsInGroupsTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        List<string> memberships = snapshot.Edges
            .Where(edge => edge.Kind == EdgeKinds.Member)
            .Select(edge => $"{edge.From}>{edge.To}")
            .Order()
            .ToList();
        CollectionAssert.AreEqual(
            new List<string> { "entra:app1>entra:group1", "entra:group2>entra:group1", "entra:user1>entra:group2" },
            memberships
        );
        CloudNode user = snapshot.Nodes.Single(node => node.ID == "entra:user1");
        Assert.AreEqual("ada@tiny.example", user.Name);
        Assert.AreEqual("Guest", user.GetSetting(SettingNames.UserType));
    }

    [TestMethod]
    public async Task ScanMarksLeftoverAccessOfDeletedIdentitiesTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        CloudNode deleted = snapshot.Nodes.Single(node => node.ID == "entra:gone1");
        Assert.AreEqual(NodeTypes.UnknownPrincipal, deleted.Type);
        Assert.IsTrue(snapshot.Edges.Any(edge => edge.From == deleted.ID && edge.To == CloudIDs.RootScope));
    }

    [TestMethod]
    public async Task ScanKeepsSecretsWithoutHintAndSkipsSamlSigningKeysTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        CloudNode credential = snapshot.Nodes.Single(node => node.Type == NodeTypes.Credential);
        Assert.AreEqual(CredentialTypes.Secret, credential.GetSetting(SettingNames.CredentialType));
        Assert.IsFalse(credential.Settings.Values.Contains("abc"));
    }

    [TestMethod]
    [DataRow("HiddenMembership", "[]", false)]
    [DataRow("HiddenMembership", """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]""", true)]
    [DataRow("Private", "[]", true)]
    public async Task ScanDoesNotCallAGroupWithHiddenMembersEmptyTest(string visibility, string members, bool isRead)
    {
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("getByIds", $$"""
                [{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},
                 {"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner","visibility":"{{visibility}}"},
                 {"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","accountEnabled":true}]
                """)
            .Answer("/beta/groups/group2/members", members);

        Snapshot snapshot = await new TenantScanner(reader, new FakeTimeProvider()).ScanAsync(_ => { }, CancellationToken.None);

        ScanCoverage principals = snapshot.Coverage.Single(coverage => coverage.Area == ScanAreas.Principals);
        Assert.AreEqual(isRead, principals.Covers(CloudIDs.ForEntra("group2")));
        Assert.IsTrue(principals.Covers(CloudIDs.ForEntra("group1")));
    }

    [TestMethod]
    public async Task ScanDropsUnusedAppsAndRolesTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        Assert.IsFalse(snapshot.Nodes.Any(node => node.Name == "Some Microsoft app"));
        Assert.IsFalse(snapshot.Nodes.Any(node => node.Name == "Unused"));
        Assert.IsFalse(snapshot.Nodes.Any(node => node.Name == "Global Administrator"));
    }

    [TestMethod]
    public async Task ScanKeepsLimitedEntraRolesApartFromTenantWideOnesTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        CloudEdge limitedRole = snapshot.Edges.Single(edge => edge.Kind == EdgeKinds.DirectoryRole);
        CloudNode role = snapshot.Nodes.Single(node => node.ID == limitedRole.To);
        Assert.AreEqual("Application Administrator, limited scope", role.Name);
        Assert.IsFalse(TakeoverAccess.IsTakeover(role));
    }

    [TestMethod]
    public async Task ScanReadsSentinelRulesAutomationsAndArrivalTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create());

        CloudNode rule = snapshot.Nodes.Single(node => node.Type == NodeTypes.SentinelRule);
        CloudNode automation = snapshot.Nodes.Single(node => node.Type == NodeTypes.SentinelAutomation);
        CloudNode table = snapshot.Nodes.Single(node => node.Type == NodeTypes.LogTable);
        Assert.AreEqual("NRT", rule.GetSetting(SettingNames.Kind));
        Assert.IsTrue(automation.IsSettingTrue(SettingNames.ClosesIncidents));
        Assert.AreEqual(new DateTimeOffset(2026, 12, 31, 9, 0, 0, TimeSpan.Zero), table.GetDate(SettingNames.LastRow));
    }

    [TestMethod]
    public async Task ScanSaysWhichAreasItCouldNotReadTest()
    {
        FakeAzureReader reader = FakeTenant.Create()
            .Fail("conditionalAccess", HttpStatusCode.Forbidden)
            .Fail("roleEligibilityScheduleInstances", HttpStatusCode.InternalServerError);

        Snapshot snapshot = await ScanAsync(reader);

        Assert.AreEqual(ScanCoverage.Denied, GetState(snapshot, ScanAreas.ConditionalAccess));
        Assert.AreEqual(ScanCoverage.Failed, GetState(snapshot, ScanAreas.EligibleRoles));
        Assert.AreEqual(ScanCoverage.Failed, GetState(snapshot, ScanAreas.EligibleDirectoryRoles));
        Assert.AreEqual(ScanCoverage.Complete, GetState(snapshot, ScanAreas.DirectoryRoles));
        Assert.AreEqual(ScanCoverage.Complete, GetState(snapshot, ScanAreas.Resources));
    }

    [TestMethod]
    public async Task ScanReadsDefenderThatWasNeverSetUpAsOffTest()
    {
        FakeAzureReader reader = FakeTenant.Create().Fail("Microsoft.Security/pricings", HttpStatusCode.NotFound);

        Snapshot snapshot = await ScanAsync(reader);

        Assert.AreEqual(ScanCoverage.Complete, GetState(snapshot, ScanAreas.Defender));
        SignalRow defenderRow = new BlindSpotAnalyzer(new TenantGraph(snapshot))
            .Analyze()
            .Signals.Single(row => row.Signal == "Defender plans are on");
        Assert.AreEqual(SignalState.No, defenderRow.States.Single());
    }

    [TestMethod]
    public async Task ScanKeepsAccessOfPartnersApartFromDeletedIdentitiesTest()
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("Microsoft.Authorization/roleAssignments?", """
            [{"id":"ra9","properties":{"principalId":"partner1","principalType":"ForeignGroup","scope":"/subscriptions/aaaa","roleDefinitionId":"/x/OWNER1"}}]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode partner = snapshot.Nodes.Single(node => node.ID == "entra:partner1");
        Assert.AreEqual("Partner group from another tenant", partner.Name);
        Assert.AreEqual(NodeTypes.Group, partner.Type);
        Assert.IsFalse(reader.Requests.Any(request => request.Contains("groups/partner1")));
        Assert.AreEqual(ScanCoverage.Complete, GetState(snapshot, ScanAreas.Principals));
    }

    [TestMethod]
    public async Task ScanAsksForAppsThatOwnGroupsTest()
    {
        FakeAzureReader reader = FakeTenant.Create();

        await ScanAsync(reader);

        // Version 1.0 leaves these owners out, so the version is the whole point here.
        Assert.IsTrue(reader.Requests.Any(request => request.StartsWith("/beta/groups/group1/owners")));
        Assert.IsFalse(reader.Requests.Any(request => request.StartsWith("/v1.0/groups/")));
    }

    [TestMethod]
    public async Task ScanSortsEveryPagedQueryTest()
    {
        FakeAzureReader reader = FakeTenant.Create();

        await ScanAsync(reader);

        List<string> queries = reader.Requests.Where(request => request.Contains(" | ")).ToList();
        Assert.IsGreaterThanOrEqualTo(6, queries.Count);
        Assert.IsTrue(queries.All(query => query.EndsWith("| order by id asc")));
    }

    [TestMethod]
    [DataRow("microsoft.dbforpostgresql/flexibleservers", """[{"properties":{"startIpAddress":"198.51.100.4","endIpAddress":"198.51.100.9"}}]""", "Deny", "198.51.100.4-198.51.100.9")]
    [DataRow("microsoft.dbformysql/flexibleservers", """[{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}]""", "Deny", "0.0.0.0-255.255.255.255")]
    [DataRow("microsoft.sql/servers", "[]", "Deny", "")]
    [DataRow("microsoft.dbformysql/flexibleservers", "[]", "Deny", "")]
    [DataRow("microsoft.cache/redis", "[]", "Allow", "")]
    [DataRow("microsoft.cache/redis", """[{"properties":{"startIP":"198.51.100.4","endIP":"198.51.100.4"}}]""", "Deny", "198.51.100.4-198.51.100.4")]
    [DataRow("microsoft.servicebus/namespaces", """[{"properties":{"defaultAction":"Deny","ipRules":[{"ipMask":"198.51.100.0/24","action":"Allow"}]}}]""", "Deny", "198.51.100.0/24")]
    [DataRow("microsoft.eventhub/namespaces", """[{"properties":{"defaultAction":"Allow","ipRules":[]}}]""", "Allow", "")]
    public async Task ScanReadsSeparateFirewallsTest(string resourceType, string rules, string defaultAction, string ranges)
    {
        FakeAzureReader reader = MakeReaderWithResource(resourceType, "{}")
            .Answer("/firewallRules?", rules)
            .Answer("/networkRuleSets?", rules);

        CloudNode resource = (await ScanAsync(reader)).Nodes.Single(node => node.Name == "thing1");

        Assert.AreEqual(defaultAction, resource.GetSetting(SettingNames.DefaultAction));
        Assert.AreEqual(ranges, string.Join(",", resource.GetList(SettingNames.AllowedIPRanges)));
    }

    [TestMethod]
    public async Task ScanMarksAFirewallItCouldNotReadTest()
    {
        FakeAzureReader reader = MakeReaderWithResource("microsoft.servicebus/namespaces", "{}")
            .Fail("/networkRuleSets?", HttpStatusCode.Forbidden);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode resource = snapshot.Nodes.Single(node => node.Name == "thing1");
        Assert.IsNull(resource.GetSetting(SettingNames.DefaultAction));
        Assert.AreEqual(ScanCoverage.Partial, GetState(snapshot, ScanAreas.Resources));
        Assert.AreEqual(ScanCoverage.Complete, GetState(snapshot, ScanAreas.Sentinel));
    }

    [TestMethod]
    [DataRow("microsoft.servicebus/namespaces", """{"disableLocalAuth":true}""")]
    [DataRow("microsoft.eventhub/namespaces", """{"disableLocalAuth":true}""")]
    [DataRow("microsoft.cache/redis", """{"disableAccessKeyAuthentication":true}""")]
    public async Task ScanReadsWhetherKeysAreTurnedOffTest(string resourceType, string properties)
    {
        Snapshot snapshot = await ScanAsync(MakeReaderWithResource(resourceType, properties));

        Assert.IsTrue(snapshot.Nodes.Single(node => node.Name == "thing1").IsSettingTrue(SettingNames.LocalAuthDisabled));
    }

    [TestMethod]
    public async Task ScanLinksManagedIdentitiesToEntraAndReadsWhoTheyTrustTest()
    {
        FakeAzureReader reader = MakeReaderWithResource(
                "microsoft.managedidentity/userassignedidentities",
                """{"principalId":"MI1"}"""
            )
            .Answer("thing1/federatedIdentityCredentials", """
                [{"name":"gh","properties":{"issuer":"https://token.actions.githubusercontent.com","subject":"repo:contoso/app"}}]
                """);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode identity = snapshot.Nodes.Single(node => node.Name == "thing1");
        Assert.IsTrue(snapshot.Edges.Any(edge =>
            edge.From == identity.ID && edge.Kind == EdgeKinds.RunsAs && edge.To == "entra:mi1"
        ));
        CloudEdge signIn = snapshot.Edges.Single(edge => edge.Kind == EdgeKinds.Credential && edge.To == "entra:mi1");
        CloudNode credential = snapshot.Nodes.Single(node => node.ID == signIn.From);
        Assert.AreEqual("repo:contoso/app", credential.GetSetting(SettingNames.Subject));
        Assert.AreEqual(identity.ID, credential.ParentID);
    }

    [TestMethod]
    [DataRow("""[{"actions":["Microsoft.Authorization/roleAssignments/write"],"condition":"only these"}]""", "only these")]
    [DataRow("""[{"actions":["*/read"]},{"actions":["Microsoft.Authorization/*"],"condition":"only these"}]""", "only these")]
    [DataRow("""[{"actions":["*/read"],"condition":"only these"},{"actions":["*"]}]""", null)]
    [DataRow("""[{"actions":["*"]},{"actions":["*"],"condition":"only these"}]""", null)]
    public async Task ScanKeepsTheConditionThatLimitsGivingOutRolesTest(string permissions, string? expected)
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("microsoft.authorization/roledefinitions", $$$"""
            [{"id":"/x/OWNER1","properties":{"roleName":"Helper","type":"BuiltInRole","permissions":{{{permissions}}}}}]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        Assert.AreEqual(expected, snapshot.Nodes.Single(node => node.ID == "role:owner1").GetSetting(SettingNames.Condition));
    }

    [TestMethod]
    public async Task ScanReadsWhetherAGroupCanHoldEntraRolesTest()
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("getByIds", """
            [{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer","isAssignableToRole":true},
             {"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner","isAssignableToRole":null}]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        Assert.AreEqual("true", snapshot.Nodes.Single(node => node.ID == "entra:group1").GetSetting(SettingNames.RoleAssignable));
        Assert.AreEqual("false", snapshot.Nodes.Single(node => node.ID == "entra:group2").GetSetting(SettingNames.RoleAssignable));
    }

    [TestMethod]
    [DataRow("""{"aadProfile":{"managed":true}}""", "true")]
    [DataRow("{}", "false")]
    [DataRow("""{"aadProfile":null}""", "false")]
    public async Task ScanReadsWhetherAClusterUsesEntraSignInTest(string properties, string expected)
    {
        Snapshot snapshot = await ScanAsync(MakeReaderWithResource(ResourceTypes.Kubernetes, properties));

        Assert.AreEqual(expected, snapshot.Nodes.Single(node => node.Name == "thing1").GetSetting(SettingNames.EntraSignIn));
    }

    [TestMethod]
    [DataRow("""{"enabledForTemplateDeployment":true}""", "true")]
    [DataRow("""{"enabledForTemplateDeployment":false}""", "false")]
    [DataRow("{}", "false")]
    [DataRow("null", null)]
    public async Task ScanReadsWhetherDeploymentsCanUseAVaultTest(string properties, string? expected)
    {
        Snapshot snapshot = await ScanAsync(MakeReaderWithResource(ResourceTypes.KeyVault, properties));

        Assert.AreEqual(expected, snapshot.Nodes.Single(node => node.Name == "thing1").GetSetting(SettingNames.TemplateDeployment));
    }

    [TestMethod]
    [DataRow("microsoft.compute/virtualmachinescalesets")]
    [DataRow("microsoft.automation/automationaccounts")]
    [DataRow("microsoft.app/containerapps")]
    [DataRow("microsoft.app/jobs")]
    [DataRow("microsoft.containerinstance/containergroups")]
    [DataRow("microsoft.logic/workflows")]
    [DataRow("microsoft.web/sites/slots")]
    [DataRow("microsoft.datafactory/factories")]
    [DataRow("microsoft.hybridcompute/machines")]
    public async Task ScanReadsTheIdentitiesOfEveryTypeTest(string resourceType)
    {
        const string group = FakeTenant.SubscriptionID + "/resourceGroups/rg1/providers";
        const string identityType = "Microsoft.ManagedIdentity/userAssignedIdentities";
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("resources | where type in~", $$"""
                [{"id":"{{group}}/{{identityType}}/NAMED","name":"NAMED","type":"{{identityType}}","properties":{"principalId":"P3"} }]
                """)
            .Answer("resources | where type !in~", $$"""
                [{"id":"{{group}}/{{resourceType}}/thing1","name":"thing1","type":"{{resourceType}}","properties":{},
                  "identity":{"principalId":"P1","userAssignedIdentities":{"/x/other":{"principalId":"P2"},"{{group}}/{{identityType}}/named":{} } } }]
                """);

        Snapshot snapshot = await ScanAsync(reader);

        string resourceID = snapshot.Nodes.Single(node => node.Name == "thing1").ID;
        List<string> identityIDs = snapshot.Edges
            .Where(edge => edge.From == resourceID && edge.Kind == EdgeKinds.RunsAs)
            .Select(edge => edge.To)
            .Order()
            .ToList();
        CollectionAssert.AreEqual(new List<string> { "entra:p1", "entra:p2", "entra:p3" }, identityIDs);
        string otherTypesQuery = reader.Requests.Single(request => request.Contains("type !in~"));
        Assert.Contains("identity", otherTypesQuery);
    }

    [TestMethod]
    public async Task ScanReadsWhichIdentityTheNodesOfAClusterUseTest()
    {
        const string properties = """{"identityProfile":{"kubeletidentity":{"objectId":"KUBE1","clientId":"c","resourceId":"/x"}}}""";

        Snapshot snapshot = await ScanAsync(MakeReaderWithResource(ResourceTypes.Kubernetes, properties));

        string clusterID = snapshot.Nodes.Single(node => node.Name == "thing1").ID;
        Assert.AreEqual("entra:kube1", snapshot.Edges.Single(edge => edge.From == clusterID && edge.Kind == EdgeKinds.RunsAs).To);
    }

    [TestMethod]
    public async Task ScanReadsOwnersOfAppsInBothPlacesTest()
    {
        const string owner = """[{"@odata.type":"#microsoft.graph.user","id":"user1"}]""";
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("/applications/obj1/owners", owner)
            .Answer("$expand=owners", $$"""
                [
                  {"id":"APP1","owners":[{"@odata.type":"#microsoft.graph.user","id":"user1"},{"@odata.type":"#microsoft.graph.user","id":"user2"}]},
                  {"id":"foreign1","owners":{{owner}}}
                ]
                """);

        Snapshot snapshot = await ScanAsync(reader);

        List<string> owners = snapshot.Edges.Where(edge => edge.Kind == EdgeKinds.Owner).Select(edge => $"{edge.From}>{edge.To}").Order().ToList();
        CollectionAssert.AreEqual(new List<string> { "entra:user1>entra:app1", "entra:user2>entra:app1" }, owners);
        Assert.IsFalse(snapshot.Nodes.Any(node => node.Name == "Some Microsoft app"));
        Assert.IsFalse(reader.Requests.Any(request => request.Contains("/servicePrincipals/app1/owners", StringComparison.OrdinalIgnoreCase)));
    }

    [TestMethod]
    public async Task ScanReadsEveryOwnerOfAnAppWithManyTest()
    {
        List<string> owners = Enumerable.Range(1, 25).Select(number => $$"""{"@odata.type":"#microsoft.graph.user","id":"owner{{number}}"}""").ToList();
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("$expand=owners", $$"""[{"id":"app1","owners":[{{string.Join(",", owners.Take(20))}}]}]""")
            .Answer("/owners?", $"[{string.Join(",", owners)}]");

        Snapshot snapshot = await ScanAsync(reader);

        Assert.HasCount(25, snapshot.Edges.Where(edge => edge.Kind == EdgeKinds.Owner && edge.To == "entra:app1").ToList());
        reader.Fail("/servicePrincipals/app1/owners", HttpStatusCode.Forbidden);
        Snapshot withoutTheRest = await ScanAsync(reader);
        ScanCoverage appCoverage = withoutTheRest.Coverage.Single(coverage => coverage.Area == ScanAreas.Apps);
        Assert.IsFalse(appCoverage.Covers("entra:app1"));
        Assert.IsTrue(appCoverage.Covers("entra:other"));
    }

    [TestMethod]
    public async Task ScanKeepsTheOwnersOfAnOwnerTest()
    {
        const string app = """{"id":"ID","appId":"client-ID","displayName":"ID","servicePrincipalType":"Application","accountEnabled":true,"appOwnerOrganizationId":"t2"}""";
        const string owners = """{"id":"APP","owners":[{"@odata.type":"#microsoft.graph.servicePrincipal","id":"OWNER"}]}""";
        List<string> chain = ["app1", "outer1", "outer2", "outer3"];
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("$expand=owners", $"[{string.Join(",", chain.Zip(chain.Skip(1), (owned, owner) => owners.Replace("APP", owned).Replace("OWNER", owner)))},{owners.Replace("APP", "unused1").Replace("OWNER", "unused2")}]")
            .Answer("/v1.0/servicePrincipals?$select", $"[{string.Join(",", chain.Append("unused1").Append("unused2").Select(objectID => app.Replace("ID", objectID)))}]");

        Snapshot snapshot = await ScanAsync(reader);

        List<string> links = snapshot.Edges.Where(edge => edge.Kind == EdgeKinds.Owner).Select(edge => $"{edge.From}>{edge.To}").Order().ToList();
        CollectionAssert.AreEqual(new List<string> { "entra:outer1>entra:app1", "entra:outer2>entra:outer1", "entra:outer3>entra:outer2" }, links);
        Assert.AreEqual("true", snapshot.Nodes.Single(node => node.ID == "entra:outer3").GetSetting(SettingNames.ForeignApp));
        Assert.IsFalse(snapshot.Nodes.Any(node => node.ID.StartsWith("entra:unused")));
    }

    [TestMethod]
    [DataRow("CLIENT1", "entra:app1")]
    [DataRow("client2", "entra:foreign1")]
    [DataRow("msi", null)]
    public async Task ScanReadsWhichAppAClusterRunsAsTest(string clientID, string? expected)
    {
        string properties = $$$"""{"servicePrincipalProfile":{"clientId":"{{{clientID}}}"} }""";

        Snapshot snapshot = await ScanAsync(MakeReaderWithResource(ResourceTypes.Kubernetes, properties));

        string clusterID = snapshot.Nodes.Single(node => node.Name == "thing1").ID;
        Assert.AreEqual(expected, snapshot.Edges.SingleOrDefault(edge => edge.From == clusterID && edge.Kind == EdgeKinds.RunsAs)?.To);
        Assert.AreEqual(expected == "entra:foreign1", snapshot.Nodes.Any(node => node.ID == "entra:foreign1"));
    }

    [TestMethod]
    [DataRow("2026-12-31T09:59:59Z", "false")]
    [DataRow("2026-12-31T10:00:01Z", "true")]
    public async Task ScanReadsAnExpiredAutomationAsOffTest(string expiresOn, string expected)
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("automationRules?", $$"""
            [{"name":"auto1","properties":{"displayName":"Close low","triggeringLogic":{"isEnabled":true,"expirationTimeUtc":"{{expiresOn}}"},"actions":[{"actionConfiguration":{"status":"Closed"} }]} }]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        Assert.AreEqual(expected, snapshot.Nodes.Single(node => node.Type == NodeTypes.SentinelAutomation).GetSetting(SettingNames.Enabled));
    }

    [TestMethod]
    public async Task ScanTellsWorkspacesWithTheSameNameApartTest()
    {
        const string workspace = """{"id":"/subscriptions/AAAA/resourceGroups/GROUP/providers/Microsoft.OperationalInsights/workspaces/LOG1","name":"LOG1","type":"microsoft.operationalinsights/workspaces","properties":{"customerId":"GROUP-guid"}}""";
        FakeAzureReader reader = FakeTenant.Create().Answer("resources | where type in~", $$"""
            [{{workspace.Replace("GROUP", "RG1")}},{{workspace.Replace("GROUP", "RG2")}},
              {"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(LOG1)","name":"SecurityInsights(LOG1)","type":"microsoft.operationsmanagement/solutions",
               "properties":{"workspaceResourceId":"/subscriptions/AAAA/resourcegroups/RG2/providers/Microsoft.OperationalInsights/workspaces/LOG1"} }]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode sentinel = snapshot.Nodes.Single(node => node.IsSettingTrue(SettingNames.SentinelEnabled));
        Assert.Contains("/rg2/", sentinel.ID);
    }

    [TestMethod]
    public async Task ScanKeepsTheGroupARoleIsLimitedToTest()
    {
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("directory/roleAssignments", """
                [{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/GROUP9"},
                 {"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/obj1"},
                 {"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/user2"}]
                """)
            .Answer("/beta/groups/group9/members", """[{"@odata.type":"#microsoft.graph.user","id":"user2","displayName":"Bo"}]""")
            .Answer("getByIds", """
                [{"@odata.type":"#microsoft.graph.group","id":"GROUP9","displayName":"Payroll admins","isAssignableToRole":true},
                 {"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},
                 {"@odata.type":"#microsoft.graph.user","id":"user2","displayName":"Bo","accountEnabled":true}]
                """);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode role = snapshot.Nodes.Single(node => node.GetSetting(SettingNames.ScopedGroup) != null);
        CloudNode group = snapshot.Nodes.Single(node => node.ID == role.GetSetting(SettingNames.ScopedGroup));
        Assert.AreEqual("entra:group9", group.ID);
        Assert.AreEqual("Payroll admins", group.Name);
        Assert.AreEqual("true", group.GetSetting(SettingNames.RoleAssignable));
        Assert.IsTrue(snapshot.Edges.Any(edge => edge.Kind == EdgeKinds.Member && edge.From == "entra:user2" && edge.To == group.ID));
        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);
        string? redactedGroupID = redacted.Nodes.Select(node => node.GetSetting(SettingNames.ScopedGroup)).Single(groupID => groupID != null);
        Assert.AreEqual(NodeTypes.Group, redacted.Nodes.Single(node => node.ID == redactedGroupID).Type);
    }

    [TestMethod]
    public async Task ScanSaysWhenOwnersCouldNotBeReadTest()
    {
        Snapshot snapshot = await ScanAsync(FakeTenant.Create().Fail("$expand=owners", HttpStatusCode.Forbidden));

        Assert.AreEqual(ScanCoverage.Partial, GetState(snapshot, ScanAreas.Apps));
    }

    [TestMethod]
    [DataRow("/obj1", "entra:app1")]
    [DataRow("/APP1", "entra:app1")]
    [DataRow("/foreign1", "entra:foreign1")]
    [DataRow("/group1", null)]
    [DataRow("/administrativeUnits/obj1", null)]
    public async Task ScanSaysWhichAppARoleIsLimitedToTest(string scope, string? expected)
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("directory/roleAssignments", $$"""
            [{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"{{scope}}"}]
            """);

        Snapshot snapshot = await ScanAsync(reader);

        CloudNode role = snapshot.Nodes.Single(node => node.Type == NodeTypes.DirectoryRole);
        Assert.AreEqual(expected, role.GetSetting(SettingNames.ScopedApp));
        Assert.IsTrue(expected == null || snapshot.Nodes.Any(node => node.ID == expected));
        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);
        string? redactedApp = redacted.Nodes.Single(node => node.Type == NodeTypes.DirectoryRole).GetSetting(SettingNames.ScopedApp);
        Assert.IsTrue(expected == null || redacted.Nodes.Any(node => node.ID == redactedApp));
    }

    private static FakeAzureReader MakeReaderWithResource(string resourceType, string properties)
    {
        return FakeTenant.Create().Answer("resources | where type in~", $$"""
            [{"id":"{{FakeTenant.SubscriptionID}}/resourceGroups/rg1/providers/{{resourceType}}/thing1","name":"thing1","type":"{{resourceType}}","properties":{{properties}} }]
            """);
    }

    private static string GetState(Snapshot snapshot, string area)
    {
        return snapshot.Coverage.Single(coverage => coverage.Area == area).State;
    }
}
