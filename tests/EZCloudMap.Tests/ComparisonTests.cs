using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;

namespace EZCloudMap.Tests;

[TestClass]
public class ComparisonTests
{
    private static readonly SampleTenant Sample = new();

    private static Snapshot Copy(Snapshot snapshot, List<CloudNode>? nodes = null, List<CloudEdge>? edges = null, List<ScanCoverage>? coverage = null)
    {
        return new Snapshot(
            snapshot.Schema, snapshot.ScannedAt, snapshot.TenantID, snapshot.TenantName, snapshot.IsRedacted,
            coverage ?? snapshot.Coverage, nodes ?? snapshot.Nodes, edges ?? snapshot.Edges
        );
    }

    private static List<TenantChange> Compare(Snapshot baseline, Snapshot current)
    {
        return SnapshotComparer.Compare(new TenantGraph(baseline), new TenantGraph(current));
    }

    [TestMethod]
    public void CompareFindsNothingInTheSameSnapshotTest()
    {
        Assert.IsEmpty(Compare(Sample.Current, Sample.Current));
    }

    [TestMethod]
    public void CompareFindsEveryPlantedChangeTest()
    {
        List<TenantChange> changes = Compare(Sample.Baseline, Sample.Current);

        Assert.HasCount(8, changes);
        Assert.AreEqual("svc-deploy-legacy became Owner of prod-payments", changes[0].Title);
        Assert.AreEqual(Severity.Critical, changes[0].Severity);
        CollectionAssert.AllItemsAreUnique(changes.Select(change => change.Key).ToList());
    }

    [TestMethod]
    public void CompareReportsLostAccessAsLowTest()
    {
        List<TenantChange> changes = Compare(Sample.Current, Sample.Baseline);

        TenantChange lostRole = changes.Single(change => change.Title == "svc-deploy-legacy is no longer Owner of prod-payments");
        Assert.AreEqual(Severity.Low, lostRole.Severity);
    }

    [TestMethod]
    public void CompareDoesNotCallUnreadAreasRemovedTest()
    {
        List<ScanCoverage> lostCoverage = Sample.Current.Coverage
            .Select(coverage => new ScanCoverage(coverage.Area, ScanCoverage.Denied, ""))
            .ToList();
        Snapshot blindScan = Copy(Sample.Current, nodes: [], edges: [], coverage: lostCoverage);

        Assert.IsEmpty(Compare(Sample.Current, blindScan));
        CollectionAssert.AreEquivalent(
            lostCoverage.Select(coverage => coverage.Area).ToList(),
            SnapshotComparer.GetAreasNotCompared(Sample.Current, blindScan)
        );
    }

    [TestMethod]
    public void GetAreasNotComparedListsAreasThatAnOlderScanDidNotKnowTest()
    {
        ScanCoverage newArea = new("Something new", ScanCoverage.Complete, "");
        Snapshot newerScan = Copy(Sample.Current, coverage: [.. Sample.Current.Coverage, newArea]);

        CollectionAssert.AreEqual(
            new List<string> { "Something new" },
            SnapshotComparer.GetAreasNotCompared(Sample.Current, newerScan)
        );
    }

    [TestMethod]
    [DataRow(null, true)]
    [DataRow("/subscriptions/unread", false)]
    [DataRow("/subscriptions/read", true)]
    public void CoversOnlyVouchesForItemsThatWereReadTest(string? itemID, bool expectedWhenKnown)
    {
        ScanCoverage withItemGap = new("area", ScanCoverage.Partial, "", ["/subscriptions/unread"]);
        ScanCoverage inDoubt = new("area", ScanCoverage.Partial, "");
        ScanCoverage complete = new("area", ScanCoverage.Complete, "");

        Assert.AreEqual(itemID != null && expectedWhenKnown, withItemGap.Covers(itemID));
        Assert.IsFalse(inDoubt.Covers(itemID));
        Assert.IsTrue(complete.Covers(itemID));
    }

    [TestMethod]
    public void CompareListsANewSubscriptionTest()
    {
        CloudNode newSubscription = new("/subscriptions/new", NodeTypes.Subscription, "surprise", CloudIDs.RootScope);
        Snapshot current = Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, newSubscription]);

        TenantChange change = Compare(Sample.Current, current).Single();

        Assert.AreEqual("The subscription surprise was added", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
    }

    [TestMethod]
    [DataRow("/subscriptions/10000000-0000-0000-0000-000000000004", Severity.High)]
    [DataRow("/subscriptions/10000000-0000-0000-0000-000000000004/resourcegroups/rg-new", Severity.Medium)]
    public void CompareRatesRolesThatReadKeysTest(string scopeID, Severity expected)
    {
        const string roleID = "role:reader-and-data-access";
        CloudNode role = new CloudNode(roleID, NodeTypes.RoleDefinition, "Reader and Data Access")
            .WithList(SettingNames.Actions, ["microsoft.storage/storageaccounts/listkeys/action", "microsoft.storage/storageaccounts/read"]);
        CloudNode resourceGroup = new("/subscriptions/10000000-0000-0000-0000-000000000004/resourcegroups/rg-new", NodeTypes.ResourceGroup, "rg-new", "/subscriptions/10000000-0000-0000-0000-000000000004");
        Snapshot baseline = Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, role, resourceGroup]);
        CloudEdge assignment = new CloudEdge(CloudIDs.ForEntra("dana"), scopeID, EdgeKinds.Role, "Reader and Data Access")
            .With(SettingNames.RoleDefinitionID, roleID);

        TenantChange change = Compare(baseline, Copy(baseline, edges: [.. baseline.Edges, assignment])).Single();

        Assert.AreEqual(expected, change.Severity);
    }

    [TestMethod]
    [DataRow("Helpdesk Administrator", Severity.High)]
    [DataRow("Groups Administrator", Severity.High)]
    [DataRow("Global Administrator", Severity.Critical)]
    [DataRow("Reports Reader", Severity.Medium)]
    public void CompareRatesEntraRolesByWhatTheyLeadToTest(string roleName, Severity expected)
    {
        CloudNode role = new(CloudIDs.ForDirectoryRole("rated"), NodeTypes.DirectoryRole, roleName);
        CloudEdge assignment = new(CloudIDs.ForEntra("dana"), role.ID, EdgeKinds.DirectoryRole, roleName);
        Snapshot current = Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, role], edges: [.. Sample.Current.Edges, assignment]);

        Assert.AreEqual(expected, Compare(Sample.Current, current).Single().Severity);
    }

    [TestMethod]
    [DataRow(ResourceTypes.KeyVault, null, Severity.High)]
    [DataRow(ResourceTypes.StorageAccount, null, Severity.Medium)]
    [DataRow(ResourceTypes.KeyVault, "Disabled", Severity.Low)]
    [DataRow("microsoft.network/routetables", null, Severity.Low)]
    public void CompareSaysWhenANewResourceIsOpenTest(string resourceType, string? publicAccess, Severity expected)
    {
        CloudNode resource = new CloudNode("/subscriptions/10000000-0000-0000-0000-000000000004/new", NodeTypes.Resource, "new")
            .With(SettingNames.ResourceType, resourceType)
            .With(SettingNames.PublicNetworkAccess, publicAccess);

        TenantChange change = Compare(Sample.Current, Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, resource])).Single();

        Assert.AreEqual(expected, change.Severity);
        Assert.AreEqual(expected > Severity.Low, change.Detail.EndsWith("Any address can reach it."));
    }

    [TestMethod]
    public void CompareSaysWhenAScaleSetOpensUpTest()
    {
        const string group = "/subscriptions/10000000-0000-0000-0000-000000000004/resourcegroups/rg/providers/";
        const string subnetID = group + "microsoft.network/virtualnetworks/net/subnets/main";
        const string scaleSetID = group + ResourceTypes.ScaleSet + "/workers";
        CloudNode scaleSet = new CloudNode(scaleSetID, NodeTypes.Resource, "workers")
            .With(SettingNames.ResourceType, ResourceTypes.ScaleSet)
            .With(SettingNames.SubnetID, subnetID)
            .WithList("networkInterfaces", [scaleSetID])
            .WithList("publicIPs", [scaleSetID + "/publicipaddressconfigurations/address"]);
        Snapshot MakeSnapshot(string source)
        {
            CloudNode rules = new CloudNode(group + "rules", NodeTypes.Resource, "rules")
                .With(SettingNames.ResourceType, ResourceTypes.NetworkSecurityGroup)
                .WithList("appliesTo", [subnetID])
                .WithList(SettingNames.InboundRules, [$"00100|allow|tcp|{source}|22|ssh|*"]);
            return Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, scaleSet, rules]);
        }

        List<TenantChange> changes = Compare(MakeSnapshot("198.51.100.4"), MakeSnapshot("*"));

        Assert.IsTrue(changes.Any(change => change.Title == "workers can now be reached from anywhere" && change.Severity == Severity.High));
    }

    [TestMethod]
    public void CompareSaysWhenANewMachineAcceptsSignInsFromAnywhereTest()
    {
        const string group = "/subscriptions/10000000-0000-0000-0000-000000000004/resourcegroups/rg/providers/";
        const string subnetID = group + "microsoft.network/virtualnetworks/net/subnets/main";
        string cardID = group + ResourceTypes.NetworkInterface + "/card";
        string addressID = group + ResourceTypes.PublicIPAddress + "/address";
        List<CloudNode> newNodes =
        [
            new CloudNode(group + "vm", NodeTypes.Resource, "vm")
                .With(SettingNames.ResourceType, ResourceTypes.VirtualMachine)
                .WithList("networkInterfaces", [cardID]),
            new CloudNode(cardID, NodeTypes.Resource, "card")
                .With(SettingNames.ResourceType, ResourceTypes.NetworkInterface)
                .With(SettingNames.SubnetID, subnetID)
                .WithList("publicIPs", [addressID])
                .WithList(NetworkExposureFinder.PrivateIPsList, ["10.0.0.4"]),
            new CloudNode(addressID, NodeTypes.Resource, "address")
                .With(SettingNames.ResourceType, ResourceTypes.PublicIPAddress)
                .With(SettingNames.PublicIPAddress, "20.1.1.1")
                .With(SettingNames.Tier, "Standard"),
            new CloudNode(group + "rules", NodeTypes.Resource, "rules")
                .With(SettingNames.ResourceType, ResourceTypes.NetworkSecurityGroup)
                .WithList("appliesTo", [subnetID])
                .WithList(SettingNames.InboundRules, ["00100|allow|tcp|*|3389|rdp|*"]),
        ];

        List<TenantChange> changes = Compare(Sample.Current, Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, .. newNodes]));

        Assert.AreEqual("Virtual machine vm was added", changes[0].Title);
        Assert.AreEqual(Severity.High, changes[0].Severity);
    }

    [TestMethod]
    [DataRow("false", "true", "The account dee was enabled again", Severity.High)]
    [DataRow("true", "false", "The account dee was disabled", Severity.Low)]
    [DataRow("unknown", "false", "The account dee was disabled", Severity.Low)]
    [DataRow("unknown", "true", null, Severity.Low)]
    [DataRow("false", "unknown", null, Severity.Low)]
    [DataRow("false", null, null, Severity.Low)]
    [DataRow(null, "false", null, Severity.Low)]
    public void CompareSaysWhenAnAccountIsEnabledAgainTest(string? before, string? after, string? expectedTitle, Severity expectedSeverity)
    {
        CloudNode user = new(CloudIDs.ForEntra("dee"), NodeTypes.User, "dee");
        Snapshot baseline = Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, user.With(SettingNames.Enabled, before)]);
        CloudNode changedUser = new CloudNode(user.ID, NodeTypes.User, "dee").With(SettingNames.Enabled, after);

        TenantChange? change = Compare(baseline, Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, changedUser])).SingleOrDefault();

        Assert.AreEqual(expectedTitle, change?.Title);
        Assert.AreEqual(expectedSeverity, change?.Severity ?? Severity.Low);
        Assert.AreEqual(ScanAreas.Principals, change?.Place.Area ?? ScanAreas.Principals);
    }

    [TestMethod]
    [DataRow(ResourceTypes.WebApp, null, 0)]
    [DataRow(ResourceTypes.WebApp, "Deny", 1)]
    [DataRow(ResourceTypes.SqlServer, null, 0)]
    public void CompareDoesNotCallAFirewallOpenedWhenItWasNotReadBeforeTest(string resourceType, string? earlierAction, int expectedCount)
    {
        CloudNode MakeResource(string? defaultAction)
        {
            return new CloudNode("/subscriptions/one/resourcegroups/rg/providers/" + resourceType + "/site", NodeTypes.Resource, "site")
                .With(SettingNames.ResourceType, resourceType)
                .With(SettingNames.PublicNetworkAccess, "Enabled")
                .With(SettingNames.DefaultAction, defaultAction);
        }

        List<TenantChange> changes = Compare(
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, MakeResource(earlierAction)]),
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, MakeResource("Allow")])
        );

        Assert.HasCount(expectedCount, changes);
    }

    [TestMethod]
    [DataRow("true", "dee was restored after it had been deleted, and is enabled", Severity.High)]
    [DataRow("false", "dee was restored after it had been deleted", Severity.Low)]
    [DataRow(null, null, Severity.Low)]
    public void CompareSaysWhenADeletedAccountIsRestoredTest(string? isEnabled, string? expectedTitle, Severity expectedSeverity)
    {
        string userID = CloudIDs.ForEntra("dee");
        CloudNode deletedUser = new CloudNode(userID, NodeTypes.UnknownPrincipal, "Deleted identity").With(SettingNames.State, EntraCollector.DeletedState);
        CloudNode restoredUser = new CloudNode(userID, NodeTypes.User, "dee").With(SettingNames.Enabled, isEnabled);

        TenantChange? change = Compare(
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, deletedUser]),
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, restoredUser])
        ).SingleOrDefault();

        Assert.AreEqual(expectedTitle, change?.Title);
        Assert.AreEqual(expectedSeverity, change?.Severity ?? Severity.Low);
    }

    [TestMethod]
    public void CompareDoesNotListTheMembersOfARestoredGroupTest()
    {
        string groupID = CloudIDs.ForEntra("team");
        CloudNode deletedGroup = new CloudNode(groupID, NodeTypes.UnknownPrincipal, "Deleted identity").With(SettingNames.State, EntraCollector.DeletedState);
        CloudNode restoredGroup = new CloudNode(groupID, NodeTypes.Group, "Team").With(SettingNames.State, "found");
        CloudEdge member = new(CloudIDs.ForEntra("dana"), groupID, EdgeKinds.Member, "member of");

        TenantChange change = Compare(
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, deletedGroup]),
            Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, restoredGroup], edges: [.. Sample.Current.Edges, member])
        ).Single();

        Assert.AreEqual("Team was restored after it had been deleted", change.Title);
        Assert.AreEqual(ScanAreas.Principals, change.Place.Area);
    }

    [TestMethod]
    public void CompareNewerItemsListsDeletedItemsButNotLostAccessTest()
    {
        CloudNode policy = new CloudNode("conditional-access:new", NodeTypes.ConditionalAccess, "MFA").With(SettingNames.State, "enabled");
        CloudEdge role = new CloudEdge(CloudIDs.ForEntra("dana"), "/subscriptions/10000000-0000-0000-0000-000000000004", EdgeKinds.Role, "Owner")
            .With(SettingNames.RoleDefinitionID, "role:new");
        Snapshot previous = Copy(Sample.Current, nodes: [.. Sample.Current.Nodes, policy], edges: [.. Sample.Current.Edges, role]);
        TenantGraph baseline = new(Sample.Current);

        TenantChange change = SnapshotComparer
            .CompareNewerItems(baseline, new TenantGraph(previous), new TenantGraph(Sample.Current))
            .Single();

        Assert.AreEqual("The Conditional Access policy “MFA” was removed", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
        Assert.IsEmpty(SnapshotComparer.CompareNewerItems(baseline, baseline, new TenantGraph(previous)));
    }

    [TestMethod]
    [DataRow("entra:app9|state|enabled|app", "Restore service principal", true)]
    [DataRow("entra:user9|state|enabled|user", "Enable account", true)]
    [DataRow("entra:user9|state|disabled|user", "Enable account", false)]
    [DataRow("entra:user9|state|disabled|user", "Restore user", true)]
    [DataRow("entra:group9|state|enabled|group", "Restore group", true)]
    [DataRow("entra:group9|state|enabled|group", "Enable account", false)]
    [DataRow("entra:group9|state|deleted|group", "Delete group", true)]
    [DataRow("entra:group9|state|deleted|group", "Delete user", false)]
    [DataRow("entra:user9|state|deleted|user", "Delete user", true)]
    [DataRow("entra:app9|state|deleted|app", "Remove service principal", true)]
    [DataRow("directory-role:x|permissions|+a|-", "Add member to role", false)]
    [DataRow("directory-role:x|permissions|+a|-", "Update role definition", true)]
    public void FindKnowsTheLogEntryOfEachEntraChangeTest(string changeKey, string watchedActivity, bool expected)
    {
        TenantChange change = new("+" + changeKey, Severity.High, ChangeTopic.EntraRole, "title", "detail", "node", new ScanPlace(ScanAreas.Apps, null));
        CloudNode rule = new CloudNode("rule", NodeTypes.SentinelRule, "rule").With(SettingNames.Query, $"AuditLogs | where OperationName == '{watchedActivity}'");

        Assert.AreEqual(expected, LoggedEvent.Find(change, new TenantGraph(Sample.Current))!.IsWatchedBy(rule));
    }

    [TestMethod]
    [DataRow("/", false, true)]
    [DataRow("/", true, false)]
    [DataRow("/providers/microsoft.management/managementgroups/top", false, true)]
    [DataRow("/providers/microsoft.management/managementgroups/hidden", false, false)]
    public void WasReadByTrustsOneReadableSubscriptionForTheRolesAboveItTest(string scopeID, bool isEverySubscriptionUnread, bool expected)
    {
        string topID = CloudIDs.ForManagementGroup("top");
        string middleID = CloudIDs.ForManagementGroup("middle");
        string hiddenID = CloudIDs.ForManagementGroup("hidden");
        List<CloudNode> scopes =
        [
            new CloudNode(topID, NodeTypes.ManagementGroup, "top", CloudIDs.RootScope),
            new CloudNode(middleID, NodeTypes.ManagementGroup, "middle", topID),
            new CloudNode(hiddenID, NodeTypes.ManagementGroup, "hidden", CloudIDs.RootScope),
            new CloudNode("/subscriptions/read", NodeTypes.Subscription, "read", middleID),
            new CloudNode("/subscriptions/unread", NodeTypes.Subscription, "unread", hiddenID),
        ];
        List<string> unreadItems = isEverySubscriptionUnread ? ["/subscriptions/read", "/subscriptions/unread"] : ["/subscriptions/unread"];
        Snapshot snapshot = Copy(
            Sample.Current,
            nodes: scopes,
            coverage: [new ScanCoverage(ScanAreas.AzureRoles, ScanCoverage.Partial, "1 reads failed.", unreadItems)]
        );

        Assert.AreEqual(expected, new ScanPlace(ScanAreas.AzureRoles, scopeID).WasReadBy(snapshot));
    }

    [TestMethod]
    public void CompareShowsOneLineWhenAGroupGetsItsFirstRoleTest()
    {
        string groupID = CloudIDs.ForEntra("newgroup");
        CloudEdge role = new CloudEdge(groupID, "/subscriptions/10000000-0000-0000-0000-000000000004", EdgeKinds.Role, "Reader")
            .With(SettingNames.RoleDefinitionID, "role:reader");
        CloudEdge member = new(CloudIDs.ForEntra("dana"), groupID, EdgeKinds.Member, "member of");
        Snapshot current = Copy(
            Sample.Current,
            nodes: [.. Sample.Current.Nodes, new CloudNode(groupID, NodeTypes.Group, "New group")],
            edges: [.. Sample.Current.Edges, role, member]
        );

        TenantChange change = Compare(Sample.Current, current).Single();

        Assert.AreEqual("New group became Reader of dev-sandbox", change.Title);
    }

    [TestMethod]
    public void AnalyzeReportsEachBlindSpotTest()
    {
        BlindSpotReport report = new BlindSpotAnalyzer(new TenantGraph(Sample.Current)).Analyze();

        Assert.IsTrue(report.HasSentinel);
        int paymentsIndex = report.Subscriptions.FindIndex(subscription => subscription.Name == "prod-payments");
        SignalRow activityLog = report.Signals.Single(row => row.Signal == "Activity log reaches Sentinel");
        Assert.AreEqual(SignalState.No, activityLog.States[paymentsIndex]);
        Assert.AreEqual(1, activityLog.States.Count(state => state == SignalState.No));
        Assert.HasCount(2, report.Quietened);
        Assert.IsTrue(report.Unwatched.Any(blindSpot => blindSpot.Title == "No rule looks for new app credentials"));
        Assert.IsFalse(report.Unwatched.Any(blindSpot => blindSpot.Title.Contains("Azure role assignments")));
    }

    [TestMethod]
    [DataRow("svc-deploy-legacy became Owner of prod-payments", SentinelVerdict.No)]
    [DataRow("sam@contoso-consulting.example joined Vendors", SentinelVerdict.Probably)]
    [DataRow("Storage stsandboxlogs was added", SentinelVerdict.ProbablyNot)]
    public void WouldSentinelSeeGivesAnHonestAnswerTest(string title, string expected)
    {
        TenantReport report = new(Sample.Current, Sample.Baseline, []);
        TenantChange change = report.Changes.Single(change => change.Title == title);

        Assert.AreEqual(expected, report.BlindSpotAnalyzer.WouldSentinelSee(change).Answer);
    }

    [TestMethod]
    [DataRow(ScanAreas.Logging, "svc-deploy-legacy became Owner of prod-payments", "sam@contoso-consulting.example joined Vendors")]
    [DataRow(ScanAreas.EntraLogging, "sam@contoso-consulting.example joined Vendors", "svc-deploy-legacy became Owner of prod-payments")]
    public void WouldSentinelSeeCantTellWhenItsLogSettingsWereNotReadTest(string unreadArea, string unsureTitle, string sureTitle)
    {
        List<ScanCoverage> coverage = Sample.Current.Coverage
            .Select(area => area.Area == unreadArea ? new ScanCoverage(area.Area, ScanCoverage.Partial, "") : area)
            .ToList();
        TenantReport report = new(Copy(Sample.Current, coverage: coverage), Sample.Baseline, []);

        string GetAnswer(string title)
        {
            TenantChange change = report.Changes.Single(change => change.Title == title);
            return report.BlindSpotAnalyzer.WouldSentinelSee(change).Answer;
        }
        Assert.AreEqual(SentinelVerdict.CantTell, GetAnswer(unsureTitle));
        Assert.AreNotEqual(SentinelVerdict.CantTell, GetAnswer(sureTitle));
    }

    [TestMethod]
    public void WouldSentinelSeeNoticesASilentTableTest()
    {
        List<CloudNode> nodes = Sample.Current.Nodes.Where(node => node.Name != "AuditLogs").ToList();
        TenantReport report = new(Copy(Sample.Current, nodes: nodes), Sample.Baseline, []);
        TenantChange change = report.Changes.Single(change => change.Topic == ChangeTopic.GroupMember);

        Assert.AreEqual(SentinelVerdict.No, report.BlindSpotAnalyzer.WouldSentinelSee(change).Answer);
    }
}
