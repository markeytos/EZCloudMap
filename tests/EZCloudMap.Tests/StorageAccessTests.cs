using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class StorageAccessTests
{
    private const string Subscription = "/subscriptions/aaaa";
    private const string Group = Subscription + "/resourcegroups/rg1";
    private const string StorageID = Group + "/providers/microsoft.storage/storageaccounts/ezstore";
    private const string ContainerID = StorageID + "/blobservices/default/containers/history";
    private const string VaultID = Group + "/providers/microsoft.keyvault/vaults/ezvault";

    private readonly List<CloudNode> _nodes =
    [
        new CloudNode(CloudIDs.RootScope, NodeTypes.RootScope, "All"),
        new CloudNode(Subscription, NodeTypes.Subscription, "prod", CloudIDs.RootScope),
        new CloudNode(Group, NodeTypes.ResourceGroup, "rg1", Subscription),
        new CloudNode(VaultID, NodeTypes.Resource, "ezvault", Group)
            .With(SettingNames.ResourceType, ResourceTypes.KeyVault).With(SettingNames.RbacAuthorization, "true"),
        MakeRole("blobreader").WithList(SettingNames.DataActions, ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"]),
        MakeRole("contributor").WithList(SettingNames.Actions, ["*"]).WithList(SettingNames.NotActions, ["Microsoft.Authorization/*/Write"]),
        MakeRole("accessadmin").WithList(SettingNames.Actions, ["Microsoft.Authorization/*"]),
        MakeRole("cryptouser").WithList(SettingNames.DataActions, ["Microsoft.KeyVault/vaults/keys/unwrap/action"]),
        new CloudNode("entra:ada", NodeTypes.User, "Ada"),
        new CloudNode("entra:bob", NodeTypes.User, "Bob"),
        new CloudNode("entra:monitor1", NodeTypes.ManagedIdentity, "ezcloudmap"),
        new CloudNode("entra:team", NodeTypes.Group, "Team"),
    ];
    private readonly List<CloudEdge> _edges = [];
    private bool _isSharedKeyOn;
    private bool _hasStorage = true;
    private string _incompleteArea = "";

    private static CloudNode MakeRole(string name)
    {
        return new CloudNode("role:" + name, NodeTypes.RoleDefinition, name);
    }

    private void Assign(string principalName, string roleName, string scopeID, string state = CloudEdge.ActiveState)
    {
        _edges.Add(new CloudEdge("entra:" + principalName, scopeID, EdgeKinds.Role, roleName, state, null)
            .With(SettingNames.RoleDefinitionID, "role:" + roleName));
    }

    private async Task<StorageAccessReport> CheckAsync(StorageAccessReport? earlier = null, string? ownObjectID = FakeMonitor.OwnObjectID)
    {
        List<CloudNode> nodes = [.. _nodes];
        if (_hasStorage)
        {
            nodes.Add(new CloudNode(StorageID, NodeTypes.Resource, "ezstore", Group)
                .With(SettingNames.ResourceType, ResourceTypes.StorageAccount)
                .With(SettingNames.SharedKeyAccess, _isSharedKeyOn ? "true" : "false"));
        }
        List<ScanCoverage> coverage = new List<string>
        {
            ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Principals,
        }
            .Select(area => new ScanCoverage(area, area == _incompleteArea ? ScanCoverage.Denied : ScanCoverage.Complete, ""))
            .ToList();
        Snapshot snapshot = new(DateTimeOffset.UnixEpoch, "t1", "Tiny", coverage, nodes, _edges);
        return await FakeMonitor.CreateChecker(ownObjectID).CheckAsync(snapshot, earlier, CancellationToken.None);
    }

    [TestMethod]
    [DataRow(ContainerID)]
    [DataRow(StorageID)]
    [DataRow(Subscription)]
    [DataRow(CloudIDs.RootScope)]
    public async Task CheckFindsDirectAndInheritedReadersTest(string scopeID)
    {
        Assign("ada", "blobreader", scopeID);

        StorageAccessReport report = await CheckAsync();

        StorageAccessHolder reader = report.Readers.Single();
        Assert.AreEqual("Ada", reader.Name);
        Assert.AreEqual("blobreader", reader.Role);
        Assert.IsFalse(reader.CanUseKey);
        Assert.IsNull(report.Problem);
    }

    [TestMethod]
    public async Task CheckFindsEligibleReadersAndGroupMembersTest()
    {
        Assign("ada", "blobreader", StorageID, CloudEdge.EligibleState);
        Assign("team", "blobreader", Group);
        _edges.Add(new CloudEdge("entra:bob", "entra:team", EdgeKinds.Member, "member"));

        List<StorageAccessHolder> readers = (await CheckAsync()).Readers;

        Assert.IsTrue(readers.Single(reader => reader.Name == "Ada").IsEligible);
        Assert.AreEqual("Team", readers.Single(reader => reader.Name == "Bob").ThroughGroup);
        Assert.HasCount(2, readers);
    }

    [TestMethod]
    public async Task CheckIgnoresOnlyItselfTest()
    {
        Assign("monitor1", "blobreader", StorageID);
        Assign("monitor1", "cryptouser", VaultID);

        StorageAccessReport report = await CheckAsync();
        StorageAccessReport reportWithoutIdentity = await CheckAsync(ownObjectID: null);

        Assert.IsEmpty(report.Readers);
        Assert.IsEmpty(report.KeyUsers);
        Assert.HasCount(1, reportWithoutIdentity.Readers);
    }

    [TestMethod]
    public async Task CheckFindsOthersThatRunAsTheMonitorTest()
    {
        foreach (string name in new List<string> { FakeMonitor.OwnAppName, "strange-app" })
        {
            string appID = $"{Group}/providers/microsoft.web/sites/{name}";
            _nodes.Add(new CloudNode(appID, NodeTypes.Resource, name, Group).With(SettingNames.ResourceType, "microsoft.web/sites"));
            _edges.Add(new CloudEdge(appID, "entra:monitor1", EdgeKinds.RunsAs, "runs as"));
        }

        string identityID = Group + "/providers/microsoft.managedidentity/userassignedidentities/ezcloudmap";
        _nodes.Add(new CloudNode(identityID, NodeTypes.Resource, "ezcloudmap", Group).With(SettingNames.ResourceType, ResourceTypes.ManagedIdentity));
        _edges.Add(new CloudEdge(identityID, "entra:monitor1", EdgeKinds.RunsAs, "runs as"));

        StorageAccessHolder reader = (await CheckAsync()).Readers.Single();

        Assert.AreEqual("strange-app", reader.Name);
        Assert.IsTrue(reader.CanUseKey);
        Assert.Contains("runs as EZCloudMap’s own identity", reader.Explanation);
    }

    [TestMethod]
    public async Task CheckSaysWhoCanAlsoUseTheKeyTest()
    {
        Assign("ada", "blobreader", StorageID);
        Assign("ada", "cryptouser", VaultID + "/keys/records");
        Assign("bob", "cryptouser", VaultID + "/keys/another");

        StorageAccessReport report = await CheckAsync();

        Assert.IsTrue(report.Readers.Single().CanUseKey);
        Assert.AreEqual("Ada", report.KeyUsers.Single().Name);
    }

    [TestMethod]
    public async Task CheckCountsAccountKeysOnlyWhileTheyWorkTest()
    {
        Assign("ada", "contributor", Group);
        Assign("bob", "accessadmin", Subscription);

        StorageAccessReport reportWithoutKeys = await CheckAsync();
        _isSharedKeyOn = true;
        StorageAccessReport reportWithKeys = await CheckAsync();

        Assert.IsEmpty(reportWithoutKeys.Readers);
        CollectionAssert.AreEquivalent(
            new List<string> { "Ada", "Bob" }, reportWithoutKeys.PossibleReaders.Select(holder => holder.Name).ToList()
        );
        Assert.AreEqual("Ada", reportWithKeys.Readers.Single().Name);
        Assert.AreEqual("Bob", reportWithKeys.PossibleReaders.Single().Name);
    }

    [TestMethod]
    public async Task CheckSaysWhenItCannotLookTest()
    {
        _hasStorage = false;
        Assert.Contains("ezstore is not in the scan", (await CheckAsync()).Problem!);

        _hasStorage = true;
        _incompleteArea = ScanAreas.AzureRoles;
        Assert.Contains(ScanAreas.AzureRoles, (await CheckAsync()).Problem!);
    }

    [TestMethod]
    public async Task CheckKeepsReadersItCannotSeeAnymoreTest()
    {
        Assign("ada", "blobreader", StorageID);
        Assign("ada", "cryptouser", VaultID);
        StorageAccessReport earlier = await CheckAsync();
        _edges.Clear();

        StorageAccessReport reportAfterRemoval = await CheckAsync(earlier);
        _incompleteArea = ScanAreas.AzureRoles;
        StorageAccessReport reportWithoutSight = await CheckAsync(earlier);

        Assert.IsEmpty(reportAfterRemoval.Readers);
        Assert.IsTrue(reportWithoutSight.Readers.Single().CanUseKey);
    }

    [TestMethod]
    public async Task RunReportsEachReaderOnceUntilTheAccessComesBackTest()
    {
        FakeTimeProvider clock = new(new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero));
        ListLogger<MonitorManager> logger = new();
        FakeAzureReader reader = FakeTenant.Create();
        MonitorManager monitorManager = FakeMonitor.Create(new InMemoryMonitorStore(), new FakeRunLock(), reader, clock, logger);
        void SetAssignments(string assignments)
        {
            reader.Answer("microsoft.authorization/roleassignments", $"[{assignments}]");
            reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{assignments}]");
        }
        async Task<int> RunAsync()
        {
            logger.Messages.Clear();
            clock.Advance(TimeSpan.FromHours(1));
            await monitorManager.RunAsync(CancellationToken.None);
            return logger.Messages.Count(message => message.StartsWith(MonitorManager.StorageAccessMessage));
        }
        string assignment = """{"id":"ra9","properties":{"principalId":"user1","principalType":"User","scope":"/subscriptions/aaaa","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/blob1"}}""";
        reader.Answer("microsoft.authorization/roledefinitions", """
            [{"id":"/providers/Microsoft.Authorization/RoleDefinitions/blob1","name":"blob1","properties":{"roleName":"Blob\nReader","type":"BuiltInRole","permissions":[{"actions":[],"notActions":[],"dataActions":["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"],"notDataActions":[]}]}}]
            """);
        reader.Answer("resources | where type in~", """
            [{"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.Storage/storageAccounts/EZStore","name":"ezstore","type":"microsoft.storage/storageaccounts","location":"westeurope","properties":{"allowSharedKeyAccess":false}},
             {"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.KeyVault/vaults/EZVault","name":"ezvault","type":"microsoft.keyvault/vaults","location":"westeurope","properties":{"enableRbacAuthorization":true}}]
            """);
        SetAssignments(assignment);

        Assert.AreEqual(1, await RunAsync(), "Access from before the first scan counts too.");
        string alert = logger.Messages.Single(message => message.StartsWith(MonitorManager.StorageAccessMessage));
        Assert.Contains("ada@tiny.example", alert);
        Assert.IsFalse(alert.Contains('\n'));
        Assert.AreEqual(0, await RunAsync());

        reader.Fail("Microsoft.Authorization/roleAssignments", System.Net.HttpStatusCode.Forbidden);
        Assert.AreEqual(0, await RunAsync());
        reader.StopFailing();
        Assert.AreEqual(0, await RunAsync(), "A scan that missed the roles must not repeat the alert.");

        SetAssignments(assignment.Replace("/subscriptions/aaaa", "/subscriptions/aaaa/resourceGroups/other"));
        Assert.AreEqual(0, await RunAsync());
        SetAssignments(assignment);
        Assert.AreEqual(1, await RunAsync());
        MonitorOverview status = await monitorManager.GetStatusAsync("ada", false, CancellationToken.None);
        Assert.HasCount(1, status.StorageAccess!.Readers);
    }
}
