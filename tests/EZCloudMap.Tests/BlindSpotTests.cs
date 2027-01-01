using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Tests;

[TestClass]
public class BlindSpotTests
{
    private const string OtherWorkspace = "/subscriptions/10000000-0000-0000-0000-000000000003/resourcegroups/rg-shared/providers/microsoft.operationalinsights/workspaces/log-other";
    private static readonly SampleTenant Sample = new();
    private static readonly TenantGraph Graph = new(Sample.Current);

    private static BlindSpotAnalyzer Analyze(List<CloudNode> nodes)
    {
        Snapshot snapshot = new(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            Sample.Current.Coverage, nodes, Sample.Current.Edges
        );
        return new BlindSpotAnalyzer(new TenantGraph(snapshot));
    }

    private static List<CloudNode> WithQuery(string query, string? workspaceID = null)
    {
        CloudNode oldRule = Graph.GetNodes(NodeTypes.SentinelRule).First(rule => rule.IsSettingTrue(SettingNames.Enabled));
        CloudNode newRule = new CloudNode(oldRule.ID, NodeTypes.SentinelRule, "The only rule", workspaceID ?? oldRule.ParentID)
            .With(SettingNames.Enabled, "true")
            .With(SettingNames.Query, query);
        return [.. Sample.Current.Nodes.Where(node => node.Type != NodeTypes.SentinelRule), newRule];
    }

    private static string GetAnswer(List<CloudNode> nodes, string key, ChangeTopic topic, string nodeID)
    {
        return Analyze(nodes).WouldSentinelSee(new TenantChange(key, Severity.High, topic, "", "", nodeID, new ScanPlace(ScanAreas.Resources, null))).Answer;
    }

    [TestMethod]
    [DataRow("AuditLogs | where OperationName == 'Add member to role'", SentinelVerdict.ProbablyNot)]
    [DataRow("AuditLogs | where OperationName == 'Add conditional access policy'", SentinelVerdict.ProbablyNot)]
    [DataRow("AuditLogs | where OperationName == 'Update conditional access policy'", SentinelVerdict.Probably)]
    [DataRow("AuditLogs | where OperationName has 'conditional access policy' and isnotempty(IPAddress)", SentinelVerdict.Probably)]
    public void DisabledConditionalAccessNeedsItsOwnRuleTest(string query, string expected)
    {
        Assert.AreEqual(
            expected,
            GetAnswer(WithQuery(query), "+conditional-access:mfa|state|disabled", ChangeTopic.EntraRole, "conditional-access:mfa")
        );
    }

    [TestMethod]
    [DataRow("-", "Microsoft.Authorization/roleAssignments/write", SentinelVerdict.ProbablyNot)]
    [DataRow("-", "Microsoft.Authorization/roleAssignments/delete", SentinelVerdict.Probably)]
    [DataRow("-", "Microsoft.Authorization/roleAssignments", SentinelVerdict.Probably)]
    [DataRow("+", "Microsoft.Authorization/roleAssignments/write", SentinelVerdict.Probably)]
    [DataRow("+", "Microsoft.Authorization/roleAssignments/delete", SentinelVerdict.ProbablyNot)]
    public void RoleChangesNeedARuleForTheSameDirectionTest(string direction, string operation, string expected)
    {
        string scopeID = Graph.GetNodes(NodeTypes.Subscription).Single(subscription => subscription.Name == "dev-sandbox").ID;

        Assert.AreEqual(
            expected,
            GetAnswer(
                WithQuery($"AzureActivity | where OperationNameValue =~ '{operation}'"),
                $"{direction}entra:dana|{EdgeKinds.Role}|{scopeID}|Reader|active",
                ChangeTopic.AzureRole,
                scopeID
            )
        );
    }

    [TestMethod]
    [DataRow("AuditLogs | where OperationName == 'Add member to group'", SentinelVerdict.ProbablyNot)]
    [DataRow("workspace('log-security').AuditLogs | where OperationName == 'Add member to group'", SentinelVerdict.CantTell)]
    public void ARuleInAnotherWorkspaceDoesNotSeeTheLogTest(string query, string expected)
    {
        List<CloudNode> nodes =
        [
            .. WithQuery(query, OtherWorkspace),
            new CloudNode(OtherWorkspace, NodeTypes.Resource, "log-other")
                .With(SettingNames.ResourceType, "microsoft.operationalinsights/workspaces")
                .With(SettingNames.SentinelEnabled, "true"),
        ];

        Assert.AreEqual(
            expected,
            GetAnswer(nodes, $"+entra:dana|{EdgeKinds.Member}|entra:vendors|member of|active", ChangeTopic.GroupMember, "entra:dana")
        );
    }

    [TestMethod]
    public void AddingAPersonIsNotSeenByARuleForPIMActivationsTest()
    {
        List<CloudNode> nodes = WithQuery("AuditLogs | where OperationName == 'Add member to role completed (PIM activation)'");

        Assert.AreEqual(
            SentinelVerdict.ProbablyNot,
            GetAnswer(nodes, $"+entra:dana|{EdgeKinds.DirectoryRole}|directory-role:x|member of|active", ChangeTopic.EntraRole, "entra:dana")
        );
    }

    [TestMethod]
    [DataRow("AzurePolicyEvaluationDetails", false)]
    [DataRow("AuditEvent", true)]
    [DataRow("allLogs", true)]
    public void OnlyTheAccessLogCountsAsLoggingAccessTest(string category, bool expected)
    {
        CloudNode vault = Graph.GetResources("microsoft.keyvault/vaults").Single(vault => vault.Name == "kv-shared");
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.ParentID == vault.ID && node.Type == NodeTypes.DiagnosticSetting
                ? new CloudNode(node.ID, node.Type, node.Name, node.ParentID).WithList(SettingNames.Categories, [category])
                : node)
            .ToList();
        BlindSpotReport report = Analyze(nodes).Analyze();

        SignalRow row = report.Signals.Single(row => row.Signal == "Key Vault access is logged");
        int sharedIndex = report.Subscriptions.FindIndex(subscription => subscription.Name == "shared-services");
        Assert.AreEqual(expected ? SignalState.Yes : SignalState.No, row.States[sharedIndex]);
    }

    private const string Subscription = "/subscriptions/20000000-0000-0000-0000-000000000001";
    private const string Group = Subscription + "/resourcegroups/rg";
    private const string Workspace = Group + "/providers/microsoft.operationalinsights/workspaces/log";

    private static BlindSpotAnalyzer AnalyzeOne(List<CloudNode> moreNodes, params List<string> unreadAreas)
    {
        List<CloudNode> nodes =
        [
            new(CloudIDs.RootScope, NodeTypes.RootScope, "Tenant root"),
            new(Subscription, NodeTypes.Subscription, "one", CloudIDs.RootScope),
            new(Group, NodeTypes.ResourceGroup, "rg", Subscription),
            .. moreNodes,
        ];
        Snapshot snapshot = new(
            Sample.Current.ScannedAt, "tenant", "Tenant",
            Sample.Current.Coverage.Where(coverage => !unreadAreas.Contains(coverage.Area)).ToList(), nodes, []
        );
        return new BlindSpotAnalyzer(new TenantGraph(snapshot));
    }

    private static CloudNode MakeResource(string resourceType, string name)
    {
        return new CloudNode($"{Group}/providers/{resourceType}/{name}", NodeTypes.Resource, name, Group)
            .With(SettingNames.ResourceType, resourceType);
    }

    private static CloudNode MakePlan(string name, string tier)
    {
        return new CloudNode($"{Subscription}/defender/{name}", NodeTypes.DefenderPlan, name, Subscription)
            .With(SettingNames.Tier, tier);
    }

    private static CloudNode MakeLogSetting(string loggedNodeID, string category)
    {
        return new CloudNode($"{loggedNodeID}/diagnostic-setting/all", NodeTypes.DiagnosticSetting, "all", loggedNodeID)
            .With(SettingNames.WorkspaceID, Workspace)
            .WithList(SettingNames.Categories, [category]);
    }

    private static SignalState GetState(BlindSpotAnalyzer analyzer, string signal)
    {
        return analyzer.Analyze().Signals.Single(row => row.Signal == signal).States.Single();
    }

    [TestMethod]
    [DataRow("Key Vault access is logged")]
    [DataRow("Kubernetes activity is logged")]
    [DataRow("Cosmos DB access is logged")]
    public void ServicesThatWereNotReadAreNotLeftOutTest(string signal)
    {
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([], ScanAreas.Resources), signal));
        Assert.IsFalse(AnalyzeOne([]).Analyze().Signals.Any(row => row.Signal == signal));
    }

    [TestMethod]
    public void AnAccessLogIsOnlyJudgedByWhatWasReadTest()
    {
        const string Signal = "Key Vault access is logged";
        CloudNode vault = MakeResource(ResourceTypes.KeyVault, "kv");
        CloudNode vaultLog = MakeLogSetting(vault.ID, "AuditEvent");

        Assert.AreEqual(SignalState.Yes, GetState(AnalyzeOne([vault, vaultLog]), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([vault, vaultLog], ScanAreas.Resources), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([vault], ScanAreas.Logging), Signal));
        // This vault surely has no log, whatever else there is.
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([vault], ScanAreas.Resources), Signal));
    }

    [TestMethod]
    public void DefenderIsOnlyOnWhenEveryNeededPlanIsKnownTest()
    {
        const string Signal = "Defender plans are on";
        CloudNode vault = MakeResource(ResourceTypes.KeyVault, "kv");
        CloudNode armPlan = MakePlan("Arm", "Standard");
        CloudNode vaultPlan = MakePlan("KeyVaults", "Standard");
        CloudNode freeVaultPlan = MakePlan("KeyVaults", "Free");

        Assert.AreEqual(SignalState.Yes, GetState(AnalyzeOne([vault, armPlan, vaultPlan]), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([vault, armPlan]), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([armPlan], ScanAreas.Resources), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([vault, armPlan], ScanAreas.Defender), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([vault, armPlan, freeVaultPlan], ScanAreas.Defender), Signal));
    }

    [TestMethod]
    public void ALogThatGoesToAnUnreadWorkspaceCanReachSentinelTest()
    {
        const string Signal = "Activity log reaches Sentinel";
        CloudNode activityLog = MakeLogSetting(Subscription, "Administrative");
        CloudNode plainWorkspace = MakeResource(ResourceTypes.LogWorkspace, "log");

        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([activityLog], ScanAreas.Resources), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([activityLog]), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([activityLog, plainWorkspace]), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([], ScanAreas.Logging), Signal));
        // Nothing sends this log anywhere, so an unread workspace changes nothing.
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([], ScanAreas.Resources), Signal));
    }

    [TestMethod]
    public void AChangeIsOnlyUnseenWhenTheWorkspaceWasReadTest()
    {
        CloudNode activityLog = MakeLogSetting(Subscription, "Administrative");
        CloudNode otherSentinel = MakeResource(ResourceTypes.LogWorkspace, "log-other").With(SettingNames.SentinelEnabled, "true");
        TenantChange change = new(
            $"+entra:dana|{EdgeKinds.Role}|{Subscription}|Reader|active", Severity.High, ChangeTopic.AzureRole,
            "", "", Subscription, new ScanPlace(ScanAreas.AzureRoles, null)
        );

        Assert.AreEqual(
            SentinelVerdict.CantTell,
            AnalyzeOne([activityLog, otherSentinel], ScanAreas.Resources).WouldSentinelSee(change).Answer
        );
        Assert.AreEqual(SentinelVerdict.No, AnalyzeOne([otherSentinel]).WouldSentinelSee(change).Answer);
    }

    [TestMethod]
    public void TheReportListsWhatWasNotReadTest()
    {
        CloudNode sentinel = MakeResource(ResourceTypes.LogWorkspace, "log").With(SettingNames.SentinelEnabled, "true");

        BlindSpotReport complete = AnalyzeOne([sentinel]).Analyze();
        BlindSpotReport incomplete = AnalyzeOne([sentinel], ScanAreas.Resources, ScanAreas.LogTables).Analyze();

        Assert.IsEmpty(complete.UnreadAreas);
        Assert.AreEqual(complete.Count.ToString(), complete.GetShortCount());
        Assert.IsNotEmpty(complete.Unwatched);
        CollectionAssert.AreEqual(new List<string> { ScanAreas.Resources, ScanAreas.LogTables }, incomplete.UnreadAreas);
        Assert.AreEqual(incomplete.Count + "+", incomplete.GetShortCount());
        // A rule in a workspace we couldn't see may be looking.
        Assert.IsEmpty(incomplete.Unwatched);
    }

    private static CloudNode MakeSentinelWorkspace()
    {
        return MakeResource(ResourceTypes.LogWorkspace, "log").With(SettingNames.SentinelEnabled, "true");
    }

    private static CloudNode MakeTable(string tableName, int daysAgo)
    {
        return new CloudNode($"{Workspace}/table/{tableName.ToLowerInvariant()}", NodeTypes.LogTable, tableName, Workspace)
            .With(SettingNames.LastRow, Sample.Current.ScannedAt.AddDays(-daysAgo).ToString("O"));
    }

    private static CloudNode MakeRule(string query)
    {
        return new CloudNode($"{Workspace}/sentinel-rule/r", NodeTypes.SentinelRule, "r", Workspace)
            .With(SettingNames.Enabled, "true")
            .With(SettingNames.Query, query);
    }

    private static List<string> FindSilentTables(BlindSpotAnalyzer analyzer)
    {
        return analyzer.Analyze().Quietened.Select(blindSpot => blindSpot.Title).ToList();
    }

    [TestMethod]
    public void TheActivityLogOnlyReachesSentinelWhenRowsArriveTest()
    {
        const string Signal = "Activity log reaches Sentinel";
        List<CloudNode> connected = [MakeSentinelWorkspace(), MakeLogSetting(Subscription, "Administrative")];

        Assert.AreEqual(SignalState.Yes, GetState(AnalyzeOne([.. connected, MakeTable("AzureActivity", 0)]), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([.. connected, MakeTable("AzureActivity", 3)]), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne(connected), Signal));
        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne(connected, ScanAreas.LogTables), Signal));
    }

    [TestMethod]
    public void ASilentWorkspaceDoesNotHideAnotherDestinationTest()
    {
        CloudNode otherSetting = new CloudNode($"{Subscription}/diagnostic-setting/other", NodeTypes.DiagnosticSetting, "other", Subscription)
            .With(SettingNames.WorkspaceID, OtherWorkspace)
            .WithList(SettingNames.Categories, ["Administrative"]);
        BlindSpotAnalyzer analyzer = AnalyzeOne([MakeSentinelWorkspace(), MakeLogSetting(Subscription, "Administrative"), otherSetting]);

        Assert.AreEqual(SignalState.CantTell, GetState(analyzer, "Activity log reaches Sentinel"));
        Assert.AreEqual(SentinelVerdict.CantTell, analyzer.WouldSentinelSee(MakeRoleChange(Subscription)).Answer);
    }

    [TestMethod]
    [DataRow("AzureActivity")]
    [DataRow("AuditLogs")]
    [DataRow("SigninLogs")]
    public void ATableThatStoppedLongAgoIsSilentTest(string tableName)
    {
        CloudNode rule = MakeRule(tableName + " | where ResultType != 0");

        CollectionAssert.AreEqual(new List<string> { tableName + " is silent" }, FindSilentTables(AnalyzeOne([MakeSentinelWorkspace(), rule])));
        Assert.IsEmpty(FindSilentTables(AnalyzeOne([MakeSentinelWorkspace(), rule, MakeTable(tableName, 0)])));
        Assert.IsEmpty(FindSilentTables(AnalyzeOne([MakeSentinelWorkspace(), rule], ScanAreas.LogTables)));
    }

    [TestMethod]
    [DataRow("Firewall_CL | take 1")]
    [DataRow("workspace('log-other').AuditLogs | take 1")]
    [DataRow("Heartbeat | take 1")]
    public void OnlyASteadyTableInTheSameWorkspaceIsMissedTest(string query)
    {
        Assert.IsEmpty(FindSilentTables(AnalyzeOne([MakeSentinelWorkspace(), MakeRule(query)])));
    }

    [TestMethod]
    [DataRow(ResourceTypes.PostgreSql, "OpenSourceRelationalDatabases")]
    [DataRow(ResourceTypes.MySql, "OpenSourceRelationalDatabases")]
    [DataRow(ResourceTypes.ContainerRegistry, "Containers")]
    [DataRow(ResourceTypes.ScaleSet, "VirtualMachines")]
    public void EachServiceNeedsItsOwnDefenderPlanTest(string resourceType, string planName)
    {
        const string Signal = "Defender plans are on";
        List<CloudNode> nodes = [MakeResource(resourceType, "x"), MakePlan("Arm", "Standard")];

        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([.. nodes, MakePlan(planName, "Free")]), Signal));
        Assert.AreEqual(SignalState.Yes, GetState(AnalyzeOne([.. nodes, MakePlan(planName, "Standard")]), Signal));
    }

    [TestMethod]
    public void AScaleSetNextToAClusterMayBeCoveredAlreadyTest()
    {
        const string Signal = "Defender plans are on";
        List<CloudNode> nodes =
        [
            MakeResource(ResourceTypes.ScaleSet, "nodes"), MakeResource(ResourceTypes.Kubernetes, "aks"),
            MakePlan("Arm", "Standard"), MakePlan("Containers", "Standard"),
        ];

        Assert.AreEqual(SignalState.CantTell, GetState(AnalyzeOne([.. nodes, MakePlan("VirtualMachines", "Free")]), Signal));
        Assert.AreEqual(SignalState.Yes, GetState(AnalyzeOne([.. nodes, MakePlan("VirtualMachines", "Standard")]), Signal));
        Assert.AreEqual(
            SignalState.No,
            GetState(AnalyzeOne([.. nodes, MakeResource(ResourceTypes.VirtualMachine, "vm"), MakePlan("VirtualMachines", "Free")]), Signal)
        );
    }

    [TestMethod]
    [DataRow("// Join with SigninLogs to see where they came from\nHeartbeat | take 1", "")]
    [DataRow("Heartbeat // like SigninLogs\n| take 1", "")]
    [DataRow("Heartbeat | where Path == @\"a\"\"b\\\" // like SigninLogs", "")]
    [DataRow("Heartbeat | where Path == @\"C:\\\" // like SigninLogs", "")]
    [DataRow("Heartbeat | where Path == @\"C:\\\" // like \"SigninLogs\"", "")]
    [DataRow("// was workspace('old')\nSigninLogs | take 1", "SigninLogs is silent")]
    [DataRow("let t = ```see https://x.example```; SigninLogs | take 1", "SigninLogs is silent")]
    [DataRow("SigninLogs | take 1 // was workspace('old')", "SigninLogs is silent")]
    [DataRow("let site = 'https://fabrikam.example'; SigninLogs | take 1", "SigninLogs is silent")]
    [DataRow("let site = \"https://fabrikam.example\"; union workspace('old').SigninLogs", "")]
    public void CommentsInARuleDoNotCountTest(string query, string expected)
    {
        List<CloudNode> nodes = [MakeSentinelWorkspace(), MakeTable("Heartbeat", 0), MakeRule(query)];
        Snapshot snapshot = new(
            Sample.Current.ScannedAt, "tenant", "Tenant", Sample.Current.Coverage,
            [new(Subscription, NodeTypes.Subscription, "one", CloudIDs.RootScope), new(Group, NodeTypes.ResourceGroup, "rg", Subscription), .. nodes], []
        );

        Assert.AreEqual(expected, string.Join(", ", FindSilentTables(new BlindSpotAnalyzer(new TenantGraph(snapshot)))));
        Assert.AreEqual(expected, string.Join(", ", FindSilentTables(new BlindSpotAnalyzer(new TenantGraph(new SnapshotRedactor().Redact(snapshot))))));
    }

    [TestMethod]
    [DataRow(ResourceTypes.Kubernetes, "KubernetesService", SignalState.Yes)]
    [DataRow(ResourceTypes.ContainerRegistry, "ContainerRegistry", SignalState.Yes)]
    [DataRow(ResourceTypes.Kubernetes, "ContainerRegistry", SignalState.No)]
    [DataRow(ResourceTypes.ContainerRegistry, "KubernetesService", SignalState.No)]
    public void AnOlderPlanStillProtectsItsOwnServiceTest(string resourceType, string planName, SignalState expected)
    {
        const string Signal = "Defender plans are on";
        List<CloudNode> nodes = [MakeResource(resourceType, "x"), MakePlan("Arm", "Standard"), MakePlan("Containers", "Free")];

        Assert.AreEqual(expected, GetState(AnalyzeOne([.. nodes, MakePlan(planName, "Standard")]), Signal));
        Assert.AreEqual(SignalState.No, GetState(AnalyzeOne([.. nodes, MakePlan(planName, "Free")]), Signal));
    }

    [TestMethod]
    public void EachSubscriptionIsJudgedByItsOwnResourcesTest()
    {
        const string OtherSubscription = "/subscriptions/22222222-2222-2222-2222-222222222222";
        CloudNode otherVault = new CloudNode($"{OtherSubscription}/resourcegroups/rg/providers/{ResourceTypes.KeyVault}/kv", NodeTypes.Resource, "kv", $"{OtherSubscription}/resourcegroups/rg")
            .With(SettingNames.ResourceType, ResourceTypes.KeyVault);
        BlindSpotReport report = AnalyzeOne(
            [
                new(OtherSubscription, NodeTypes.Subscription, "two", CloudIDs.RootScope),
                new($"{OtherSubscription}/resourcegroups/rg", NodeTypes.ResourceGroup, "rg", OtherSubscription), otherVault,
            ]
        ).Analyze();

        CollectionAssert.AreEqual(new List<string> { "one", "two" }, report.Subscriptions.Select(subscription => subscription.Name).ToList());
        CollectionAssert.AreEqual(
            new List<SignalState> { SignalState.NotUsed, SignalState.No },
            report.Signals.Single(row => row.Signal == "Key Vault access is logged").States
        );
    }

    [TestMethod]
    public void EachKindOfChangeIsMatchedWithItsOwnRulesTest()
    {
        BlindSpotAnalyzer analyzer = AnalyzeOne(
            [
                MakeSentinelWorkspace(), MakeLogSetting(Subscription, "Administrative"), MakeTable("AzureActivity", 0),
                MakeRule("AzureActivity | where OperationNameValue =~ 'Microsoft.Authorization/roleAssignments/write'"),
            ]
        );
        TenantChange given = MakeRoleChange(Subscription);
        TenantChange removed = new(
            "-" + given.Key[1..], Severity.High, ChangeTopic.AzureRole, "", "", Subscription, new ScanPlace(ScanAreas.AzureRoles, null)
        );

        Assert.AreEqual(SentinelVerdict.Probably, analyzer.WouldSentinelSee(given).Answer);
        Assert.AreEqual(SentinelVerdict.ProbablyNot, analyzer.WouldSentinelSee(removed).Answer);
        Assert.AreEqual(SentinelVerdict.Probably, analyzer.WouldSentinelSee(given).Answer);
    }

    private static TenantChange MakeRoleChange(string scopeID)
    {
        return new TenantChange(
            $"+entra:dana|{EdgeKinds.Role}|{scopeID}|Reader|active", Severity.High, ChangeTopic.AzureRole,
            "", "", scopeID, new ScanPlace(ScanAreas.AzureRoles, null)
        );
    }

    [TestMethod]
    [DataRow("/providers/microsoft.management/managementgroups/platform")]
    [DataRow(CloudIDs.RootScope)]
    public void AChangeAboveTheSubscriptionsCanBeLoggedElsewhereTest(string scopeID)
    {
        SentinelVerdict verdict = AnalyzeOne([MakeSentinelWorkspace()]).WouldSentinelSee(MakeRoleChange(scopeID));

        Assert.AreEqual(SentinelVerdict.CantTell, verdict.Answer);
        Assert.Contains("management group", verdict.Reason);
    }

    [TestMethod]
    public void RedactedSnapshotsGiveTheSameAnswersTest()
    {
        TenantReport open = new(Sample.Current, Sample.Baseline, []);
        SnapshotRedactor redactor = new();
        TenantReport redacted = new(redactor.Redact(Sample.Current), redactor.Redact(Sample.Baseline), []);

        CollectionAssert.AreEquivalent(DescribeAnswers(open), DescribeAnswers(redacted));
    }

    private static List<string> DescribeAnswers(TenantReport report)
    {
        return report.Changes
            .Select(change => $"{change.Topic} {change.Severity}: {report.BlindSpotAnalyzer.WouldSentinelSee(change).Answer}")
            .ToList();
    }
}
