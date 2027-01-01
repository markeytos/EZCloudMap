using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Threats;

namespace EZCloudMap.Tests;

[TestClass]
public class ThreatModelTests
{
    private static readonly SampleTenant Sample = new();
    private static readonly TenantReport Report = new(Sample.Current, null, []);

    private static ThreatModel Build(TenantReport report, string scopeName)
    {
        return report.ThreatModels.Build(report.ThreatModels.GetScopes().Single(scope => scope.Name == scopeName));
    }

    private static TenantReport ReportWith(List<CloudNode> moreNodes, List<CloudEdge> moreEdges)
    {
        return ReportOf([.. Sample.Current.Nodes, .. moreNodes], [.. Sample.Current.Edges, .. moreEdges]);
    }

    private static List<ScanCoverage> CoverageWithout(string area)
    {
        return Sample.Current.Coverage.Where(coverage => coverage.Area != area).ToList();
    }

    private static TenantReport ReportOf(List<CloudNode> nodes, List<CloudEdge> edges, List<ScanCoverage>? coverage = null)
    {
        Snapshot snapshot = new(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            coverage ?? Sample.Current.Coverage, nodes, edges
        );
        return new TenantReport(snapshot, null, []);
    }

    private static CloudEdge Assign(string principalID, string scopeName, string roleKey, string roleName, string state = CloudEdge.ActiveState)
    {
        string scopeID = Sample.Current.Nodes
            .Single(node => node.Name == scopeName && node.Type is NodeTypes.Subscription or NodeTypes.ResourceGroup or NodeTypes.Resource && node.Name == scopeName)
            .ID;
        return new CloudEdge(principalID, scopeID, EdgeKinds.Role, roleName, state, null)
            .With(SettingNames.RoleDefinitionID, "role:" + roleKey);
    }

    private static List<string> GetTitles(ThreatModel model)
    {
        return model.Threats.Select(threat => threat.Title).ToList();
    }

    private static List<string> DescribeFlows(ThreatModel model)
    {
        return model.Flows
            .Select(flow => $"{model.GetElement(flow.FromKey).Name} > {model.GetElement(flow.ToKey).Name}: {flow.Label}")
            .ToList();
    }

    [TestMethod]
    public void BuildDrawsWhoReachesWhatTest()
    {
        List<string> flows = DescribeFlows(Build(Report, "rg-payments"));

        CollectionAssert.IsSubsetOf(
            new List<string>
            {
                "Internet > vm-jump-01: Any address, port 22", "Internet > sql-payments: 2 IP ranges",
                "vm-jump-01 > kv-payments: can let itself in", "payments-api > kv-payments: reads secrets",
                "Platform Engineers > kv-payments: reads secrets", "svc-deploy-legacy > kv-payments: can let itself in",
            },
            flows
        );
    }

    [TestMethod]
    public void BuildPutsEverythingInsideItsBoundaryTest()
    {
        foreach (CloudNode scope in Report.ThreatModels.GetScopes())
        {
            ThreatModel model = Report.ThreatModels.Build(scope);
            foreach (ThreatElement element in model.Elements)
            {
                TrustBoundary boundary = model.Boundaries.Single(boundary => boundary.Key == element.BoundaryKey);
                Assert.IsTrue(element.Left > boundary.Left && element.Top > boundary.Top);
                Assert.IsTrue(element.Left + ThreatModelLayout.ElementWidth < boundary.Left + boundary.Width);
                Assert.IsTrue(element.Top + ThreatModelLayout.ElementHeight < boundary.Top + boundary.Height);
            }
            Assert.AreEqual(model.Elements.Count, model.Elements.DistinctBy(element => $"{element.Left},{element.Top}").Count());
        }
    }

    [TestMethod]
    public void BuildKeepsProofApartFromQuestionsTest()
    {
        ThreatModel model = Build(Report, "rg-payments");

        Threat openPort = model.Threats.Single(threat => threat.Title == "vm-jump-01 accepts sign-ins from the whole internet");
        Assert.AreEqual(ThreatCategory.Spoofing, openPort.Category);
        Assert.AreEqual(Severity.High, openPort.Severity);
        Assert.IsTrue(model.Threats.Single(threat => threat.Title == "How long would it take to restore kv-payments?").IsQuestion);
        Assert.HasCount(6, model.Threats.Select(threat => threat.Category).Distinct().ToList());
        CollectionAssert.AreEqual(
            Enumerable.Range(1, model.Threats.Count).ToList(),
            model.Threats.Select(threat => threat.Number).ToList()
        );
    }

    [TestMethod]
    public void BuildSaysWhenAccessIsNotLoggedTest()
    {
        List<string> sandboxThreats = Build(Report, "rg-sandbox").Threats.Select(threat => threat.Title).ToList();
        List<string> paymentThreats = Build(Report, "rg-payments").Threats.Select(threat => threat.Title).ToList();

        Assert.Contains("Nobody can see who used kv-sandbox", sandboxThreats);
        Assert.IsFalse(paymentThreats.Contains("Nobody can see who used kv-payments"));
    }

    [TestMethod]
    public void BuildLeavesOutOtherScopesTest()
    {
        ThreatModel model = Build(Report, "rg-web");

        Assert.IsFalse(model.Elements.Any(element => element.Name == "kv-payments"));
        Assert.IsFalse(model.Threats.Any(threat => threat.Title.Contains("vm-jump-01")));
    }

    [TestMethod]
    public void BuildLimitsLargeScopesTest()
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web").ID;
        List<CloudNode> manyVaults = Enumerable
            .Range(0, 50)
            .Select(number => new CloudNode($"{groupID}/providers/microsoft.keyvault/vaults/many{number}", NodeTypes.Resource, $"many{number}", groupID)
                .With(SettingNames.ResourceType, "microsoft.keyvault/vaults"))
            .ToList();
        Snapshot big = new(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            Sample.Current.Coverage, [.. Sample.Current.Nodes, .. manyVaults], Sample.Current.Edges
        );

        ThreatModel model = Build(new TenantReport(big, null, []), "rg-web");

        Assert.IsLessThanOrEqualTo(31, model.Elements.Count);
        Assert.IsGreaterThan(0, model.HiddenCount);
    }

    [TestMethod]
    public void MarkdownCantBeHijackedByANameTest()
    {
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.Name == "Platform Engineers"
                ? new CloudNode(node.ID, node.Type, "x\"] | ![pic](https://evil.example/a) <b>\n```", node.ParentID)
                : node)
            .ToList();
        Snapshot hostile = new(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            Sample.Current.Coverage, nodes, Sample.Current.Edges
        );

        string markdown = ThreatModelMarkdown.Write(Build(new TenantReport(hostile, null, []), "rg-payments"));

        Assert.IsFalse(markdown.Contains("![pic]"));
        Assert.IsFalse(markdown.Contains("<b>"));
        Assert.AreEqual(3, markdown.Split("```").Length, "Only the diagram itself may open and close a code block.");
    }

    [TestMethod]
    public void MarkdownListsEveryFlowAndThreatTest()
    {
        ThreatModel model = Build(Report, "rg-payments");

        string markdown = ThreatModelMarkdown.Write(model);

        Assert.AreEqual(model.Flows.Count, markdown.Split(" -->|").Length - 1);
        Assert.IsTrue(model.Threats.All(threat => markdown.Contains($"\n| {threat.Number} | ")));
    }

    [TestMethod]
    public void ThreatDragonFileConnectsEveryFlowTest()
    {
        ThreatModel model = Build(Report, "rg-payments");

        using JsonDocument file = JsonDocument.Parse(ThreatDragonFile.Write(model));

        List<JsonElement> cells = file.RootElement.GetProperty("detail").GetProperty("diagrams")[0].GetProperty("cells").EnumerateArray().ToList();
        HashSet<string> cellIDs = cells.Select(cell => cell.GetProperty("id").GetString()!).ToHashSet();
        List<JsonElement> flows = cells.Where(cell => cell.GetProperty("shape").GetString() == "flow").ToList();
        Assert.HasCount(model.Flows.Count, flows);
        Assert.IsTrue(flows.All(flow => cellIDs.Contains(flow.GetProperty("source").GetProperty("cell").GetString()!)
            && cellIDs.Contains(flow.GetProperty("target").GetProperty("cell").GetString()!)));
        int threatCount = cells
            .Where(cell => cell.GetProperty("data").TryGetProperty("threats", out _))
            .Sum(cell => cell.GetProperty("data").GetProperty("threats").GetArrayLength());
        Assert.AreEqual(model.Threats.Count(threat => threat.SubjectKey != model.Scope.ID), threatCount);
    }

    [TestMethod]
    public void BuildShowsWhoHasARoleInThisScopeTest()
    {
        string guestID = Report.Graph.GetNodes(NodeTypes.User)
            .First(user => user.GetSetting(SettingNames.UserType) == "Guest").ID;
        string expected = $"A guest, {Report.Graph.GetName(guestID)}, is Owner of dev-sandbox";
        TenantReport report = ReportWith([], [Assign(guestID, "dev-sandbox", "owner", "Owner")]);

        Threat threat = Build(report, "dev-sandbox").Threats.Single(threat => threat.Title == expected);
        Assert.AreEqual(guestID, threat.SubjectKey);
        Assert.Contains(expected, GetTitles(Build(report, "rg-sandbox")));
        Assert.DoesNotContain(expected, GetTitles(Build(report, "rg-web")));
    }

    [TestMethod]
    public void BuildShowsTheWayInOnlyWhereItPassesTest()
    {
        List<string> scopesWithTheWayIn = Report.ThreatModels.GetScopes()
            .Where(scope => GetTitles(Report.ThreatModels.Build(scope)).Any(title => title.StartsWith("The internet can reach")))
            .Select(scope => scope.Name)
            .Order()
            .ToList();

        CollectionAssert.AreEqual(new List<string> { "prod-payments", "rg-payments" }, scopesWithTheWayIn);
    }

    [TestMethod]
    public void BuildFollowsServicesThroughGroupsTest()
    {
        string machineID = Report.Graph.GetNodes(NodeTypes.Resource).Single(resource => resource.Name == "vm-jump-01").ID;
        string identityID = Report.Graph.GetOutgoing(machineID, EdgeKinds.RunsAs).Single().To;
        TenantReport report = ReportWith(
            [
                new CloudNode("entra:outer", NodeTypes.Group, "Outer group"),
                new CloudNode("entra:inner", NodeTypes.Group, "Inner group"),
            ],
            [
                new CloudEdge(identityID, "entra:inner", EdgeKinds.Member, "member of"),
                new CloudEdge("entra:inner", "entra:outer", EdgeKinds.Member, "member of"),
                Assign("entra:outer", "rg-web", "owner", "Owner"),
            ]
        );

        List<string> flows = DescribeFlows(Build(report, "rg-web"));

        Assert.Contains("vm-jump-01 > stwebassets: can let itself in, through Outer group", flows);
        Assert.Contains("Outer group > stwebassets: can let itself in", flows);
    }

    [TestMethod]
    public void BuildShowsStandingAccessNextToARoleToActivateTest()
    {
        string userID = Report.Graph.GetNodes(NodeTypes.User)
            .First(user => Report.Graph.GetGroupsOf(user.ID).Count == 0).ID;
        string userName = Report.Graph.GetName(userID);
        TenantReport report = ReportWith(
            [],
            [
                Assign(userID, "rg-web", "owner", "Owner", CloudEdge.EligibleState),
                Assign(userID, "stwebassets", "blob-reader", "Storage Blob Data Reader"),
            ]
        );

        List<string> flows = DescribeFlows(Build(report, "rg-web"));

        Assert.Contains($"{userName} > stwebassets: reads files, and can let itself in after activating the role", flows);
        Assert.Contains($"{userName} > cosmos-orders: can let itself in after activating the role", flows);
    }

    /// People who may change vaults, but not read what is in them.
    private static TenantReport ReportWithVaultEditors(int count)
    {
        List<CloudNode> people = Enumerable
            .Range(1, count)
            .Select(number => new CloudNode($"entra:person{number}", NodeTypes.User, $"person{number}"))
            .ToList();
        CloudNode vaultEditor = new CloudNode("role:vault-editor", NodeTypes.RoleDefinition, "Vault Editor")
            .WithList(SettingNames.Actions, ["microsoft.keyvault/vaults/write"]);
        return ReportWith(
            [.. people, vaultEditor],
            people.Select(person => Assign(person.ID, "rg-shared", "vault-editor", "Vault Editor")).ToList()
        );
    }

    [TestMethod]
    public void BuildAsksAboutAccessThatIsNotDrawnTest()
    {
        ThreatModel model = Build(ReportWithVaultEditors(1), "rg-shared");

        Threat question = model.Threats.Single(threat => threat.Title == "Should person1 be able to change kv-shared?");
        Assert.IsTrue(question.IsQuestion);
        Assert.IsFalse(model.Elements.Any(element => element.Name == "person1"));
    }

    [TestMethod]
    public void BuildDrawsWhoCanReadSecretsThroughADeploymentTest()
    {
        ThreatModel model = Build(Report, "rg-shared");

        Assert.IsTrue(model.Elements.Any(element => element.Name == "backup-runner"));
    }

    [TestMethod]
    public void BuildShortensALongListOfNamesTest()
    {
        Assert.Contains(
            "Should person1, person2, person3, person4, person5 and 4 more be able to change kv-shared?",
            GetTitles(Build(ReportWithVaultEditors(9), "rg-shared"))
        );
    }

    [TestMethod]
    public void BuildAsksWhenTheNetworkWasNotReadTest()
    {
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.Name == "sql-payments"
                ? new CloudNode(node.ID, node.Type, node.Name, node.ParentID)
                    .With(SettingNames.ResourceType, node.GetSetting(SettingNames.ResourceType))
                : node)
            .ToList();

        ThreatModel model = Build(ReportOf(nodes, Sample.Current.Edges), "rg-payments");

        Assert.IsTrue(model.Threats.Single(threat => threat.Title == "Can the internet reach sql-payments?").IsQuestion);
        Assert.IsFalse(DescribeFlows(model).Any(flow => flow.StartsWith("Internet > sql-payments")));
        Assert.DoesNotContain("Can the internet reach sql-payments?", GetTitles(Build(Report, "rg-payments")));
    }

    [TestMethod]
    [DataRow(ScanAreas.Resources)]
    [DataRow(ScanAreas.AzureRoles)]
    [DataRow(ScanAreas.EligibleRoles)]
    [DataRow(ScanAreas.Apps)]
    [DataRow(ScanAreas.Principals)]
    [DataRow(ScanAreas.DirectoryRoles)]
    [DataRow(ScanAreas.EligibleDirectoryRoles)]
    [DataRow(ScanAreas.Policies)]
    [DataRow(ScanAreas.Logging)]
    public void EveryFileSaysWhatWasNotReadTest(string area)
    {
        List<ScanCoverage> denied = [.. CoverageWithout(area), new ScanCoverage(area, ScanCoverage.Denied, "")];

        // An area that the coverage list doesn't mention is as unread as a denied one.
        foreach (List<ScanCoverage> coverage in new List<List<ScanCoverage>> { denied, CoverageWithout(area) })
        {
            ThreatModel model = Build(ReportOf(Sample.Current.Nodes, Sample.Current.Edges, coverage), "rg-web");
            using JsonDocument file = JsonDocument.Parse(ThreatDragonFile.Write(model));

            CollectionAssert.AreEqual(new List<string> { area }, model.UnreadAreas);
            Assert.Contains($"These areas couldn’t be read in full: {area}.", model.DescribeUnread());
            Assert.Contains($"This model is incomplete. These areas couldn’t be read in full: {area}.", ThreatModelMarkdown.Write(model));
            Assert.Contains(model.DescribeUnread(), file.RootElement.GetProperty("summary").GetProperty("description").GetString()!);
            Assert.Contains(
                model.DescribeUnread(),
                file.RootElement.GetProperty("detail").GetProperty("diagrams")[0].GetProperty("cells").EnumerateArray()
                    .Single(cell => cell.GetProperty("shape").GetString() == "td-text-block")
                    .GetProperty("data").GetProperty("name").GetString()!
            );
        }
    }

    [TestMethod]
    public void ACompleteScanHasNoWarningTest()
    {
        ThreatModel model = Build(Report, "rg-web");

        Assert.IsEmpty(model.UnreadAreas);
        Assert.AreEqual("", model.DescribeUnread());
        Assert.DoesNotContain("incomplete", ThreatModelMarkdown.Write(model));
        Assert.DoesNotContain("incomplete", ThreatDragonFile.Write(model));
    }

    [TestMethod]
    public void NothingIsOnlyCertainWhenEverythingWasReadTest()
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web").ID;
        string quietGroupID = groupID.Replace("rg-web", "rg-quiet");
        List<CloudNode> nodes =
        [
            .. Sample.Current.Nodes.Where(node => node.Type is NodeTypes.RootScope or NodeTypes.Subscription),
            new(quietGroupID, NodeTypes.ResourceGroup, "rg-quiet", CloudIDs.GetContainer(groupID)),
            new CloudNode($"{quietGroupID}/providers/microsoft.operationalinsights/workspaces/log-quiet", NodeTypes.Resource, "log-quiet", quietGroupID)
                .With(SettingNames.ResourceType, ResourceTypes.LogWorkspace),
        ];
        ThreatModel complete = Build(ReportOf(nodes, []), "rg-quiet");
        ThreatModel incomplete = Build(ReportOf(nodes, [], CoverageWithout(ScanAreas.AzureRoles)), "rg-quiet");

        Assert.IsEmpty(incomplete.Flows);
        Assert.Contains("found nobody outside", ThreatModelMarkdown.Write(complete));
        Assert.DoesNotContain("found nobody outside", ThreatModelMarkdown.Write(incomplete));
        Assert.Contains("Someone may still reach the data in here.", ThreatModelMarkdown.Write(incomplete));
        Assert.AreEqual("Nothing found here.", complete.DescribeNoThreats());
        Assert.AreEqual("Nothing to show here, but not everything was read.", incomplete.DescribeNoThreats());
    }

    [TestMethod]
    public void AGapElsewhereDoesNotMakeThisModelIncompleteTest()
    {
        CloudNode web = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web");
        CloudNode otherSubscription = Report.Graph.GetNodes(NodeTypes.Subscription)
            .First(subscription => !Report.Graph.IsWithin(web.ID, subscription.ID));

        Assert.IsEmpty(BuildWithUnreadItem(ScanAreas.AzureRoles, otherSubscription.ID).UnreadAreas);
        Assert.HasCount(1, BuildWithUnreadItem(ScanAreas.AzureRoles, CloudIDs.GetContainer(web.ID)!).UnreadAreas);
        Assert.HasCount(1, BuildWithUnreadItem(ScanAreas.Resources, $"{web.ID}/providers/microsoft.sql/servers/sql").UnreadAreas);
        Assert.HasCount(1, BuildWithUnreadItem(ScanAreas.Principals, "entra:some-group").UnreadAreas);
    }

    private static ThreatModel BuildWithUnreadItem(string area, string unreadItemID)
    {
        List<ScanCoverage> coverage = [.. CoverageWithout(area), new ScanCoverage(area, ScanCoverage.Partial, "", [unreadItemID])];
        return Build(ReportOf(Sample.Current.Nodes, Sample.Current.Edges, coverage), "rg-web");
    }

    [TestMethod]
    [DataRow("", Severity.High, "Anyone on the internet can reach it.")]
    [DataRow("198.51.100.4/32", Severity.Medium, "From the internet, only 1 IP range can reach it.")]
    [DataRow("0.0.0.0/0", Severity.High, "Anyone on the internet can reach it.")]
    public void OnlyAServiceOpenToAnyoneIsAHighRiskTest(string allowedRange, Severity expectedSeverity, string expectedReason)
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-shared").ID;
        CloudNode cluster = new CloudNode($"{groupID}/providers/{ResourceTypes.Kubernetes}/aks-limited", NodeTypes.Resource, "aks-limited", groupID)
            .With(SettingNames.ResourceType, ResourceTypes.Kubernetes)
            .WithList(SettingNames.AllowedIPRanges, allowedRange == "" ? [] : [allowedRange]);

        Threat threat = FindTakeoverThreat(cluster);

        Assert.AreEqual(expectedSeverity, threat.Severity);
        Assert.EndsWith(expectedReason, threat.Reason);
    }

    [TestMethod]
    public void APrivateServiceIsNotSaidToBeReachableTest()
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-shared").ID;
        CloudNode cluster = new CloudNode($"{groupID}/providers/{ResourceTypes.Kubernetes}/aks-private", NodeTypes.Resource, "aks-private", groupID)
            .With(SettingNames.ResourceType, ResourceTypes.Kubernetes)
            .With(SettingNames.PrivateCluster, "true");

        Threat threat = FindTakeoverThreat(cluster);

        Assert.AreEqual(Severity.Medium, threat.Severity);
        Assert.EndsWith("The internet can’t reach it.", threat.Reason);
    }

    [TestMethod]
    public void AScaleSetIsJudgedLikeAMachineTest()
    {
        CloudNode openMachine = Sample.Current.Nodes.Single(node => node.Name == "vm-jump-01" && node.Type == NodeTypes.Resource);
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-shared").ID;
        CloudNode scaleSet = new CloudNode($"{groupID}/providers/{ResourceTypes.ScaleSet}/workers", NodeTypes.Resource, "workers", groupID)
            .With(SettingNames.ResourceType, ResourceTypes.ScaleSet)
            .WithList(ResourceMapper.NetworkInterfacesList, openMachine.GetList(ResourceMapper.NetworkInterfacesList));

        Assert.AreEqual(Severity.High, FindTakeoverThreat(scaleSet).Severity);
        Assert.Contains("Internet > workers: Any address, port 22", DescribeFlows(Build(ReportWith([scaleSet], []), "rg-shared")));
    }

    private static Threat FindTakeoverThreat(CloudNode service)
    {
        CloudNode identity = new("entra:" + service.Name, NodeTypes.ManagedIdentity, "id-" + service.Name);
        CloudEdge vaultAccess = Assign(identity.ID, "kv-shared", "owner", "Owner");
        TenantReport report = ReportWith([service, identity], [new CloudEdge(service.ID, identity.ID, EdgeKinds.RunsAs, ""), vaultAccess]);
        return Build(report, "rg-shared").Threats.Single(threat =>
            threat.Title.StartsWith($"Whoever takes over {service.Name} also gets into")
        );
    }

    [TestMethod]
    public void TheRiskiestScopeHasTheMostSeriousFindingsTest()
    {
        List<CloudNode> groups = Report.ThreatModels.GetScopes()
            .Where(scope => scope.Type == NodeTypes.ResourceGroup)
            .ToList();
        Dictionary<string, int> seriousCounts = groups.ToDictionary(
            group => group.ID,
            group => Report.Findings.Count(finding =>
                finding.Severity >= Severity.High
                && finding.RelatedIDs.Any(subjectID => Report.Graph.IsWithin(subjectID, group.ID))
            )
        );

        CloudNode riskiestScope = Report.ThreatModels.FindRiskiestScope()!;

        Assert.AreEqual(seriousCounts.Values.Max(), seriousCounts[riskiestScope.ID]);
        Assert.IsGreaterThan(seriousCounts.Values.Min(), seriousCounts.Values.Max());
        Assert.IsNull(ReportOf([], []).ThreatModels.FindRiskiestScope());
    }

    private static List<CloudNode> MakeQuietStores(int count)
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web").ID.Replace("rg-web", "rg-stores");
        List<CloudNode> nodes =
        [
            .. Sample.Current.Nodes.Where(node => node.Type is NodeTypes.RootScope or NodeTypes.Subscription or NodeTypes.RoleDefinition),
            new(groupID, NodeTypes.ResourceGroup, "rg-stores", CloudIDs.GetContainer(groupID)),
        ];
        for (int number = 0; number < count; number++)
        {
            nodes.Add(
                new CloudNode($"{groupID}/providers/{ResourceTypes.StorageAccount}/st{number:00}", NodeTypes.Resource, $"st{number:00}", groupID)
                    .With(SettingNames.ResourceType, ResourceTypes.StorageAccount)
                    .With(SettingNames.PublicNetworkAccess, "Disabled")
            );
        }
        return nodes;
    }

    [TestMethod]
    public void AResourceWithAFlowIsDrawnBeforeOneWithoutTest()
    {
        List<CloudNode> nodes = MakeQuietStores(21);
        CloudNode reader = new("entra:eve", NodeTypes.User, "eve");
        CloudEdge access = new CloudEdge(reader.ID, nodes[^1].ID, EdgeKinds.Role, "Owner").With(SettingNames.RoleDefinitionID, "role:owner");

        ThreatModel model = Build(ReportOf([.. nodes, reader], [access]), "rg-stores");

        Assert.AreEqual(1, model.HiddenCount);
        Assert.HasCount(1, model.Flows);
        Assert.AreEqual(nodes[^1].ID, model.Flows[0].ToKey);
    }

    [TestMethod]
    public void AModelWithHiddenItemsDoesNotSayNobodyTest()
    {
        ThreatModel model = Build(ReportOf(MakeQuietStores(21), []), "rg-stores");

        Assert.IsEmpty(model.Flows);
        Assert.Contains("No flows to show, but 1 items are not drawn.", ThreatModelMarkdown.Write(model));
        Assert.DoesNotContain("found nobody outside", ThreatModelMarkdown.Write(model));
        Assert.Contains("found nobody outside", ThreatModelMarkdown.Write(Build(ReportOf(MakeQuietStores(20), []), "rg-stores")));
    }

    [TestMethod]
    public void OnlyADeletedIdentityIsCalledDeletedTest()
    {
        CloudNode deleted = new CloudNode("entra:gone", NodeTypes.UnknownPrincipal, "Deleted identity").With(SettingNames.State, "deleted");
        List<CloudEdge> access = [Assign("entra:gone", "kv-shared", "owner", "Owner"), Assign("entra:unread", "kv-shared", "owner", "Owner")];

        ThreatModel model = Build(ReportWith([deleted], access), "rg-shared");

        Assert.AreEqual("Deleted identity", model.GetElement("entra:gone").Description);
        Assert.AreEqual("Identity that couldn’t be looked up", model.GetElement("entra:unread").Description);
    }

    [TestMethod]
    [DataRow("1. Admins", "1.#160;Admins")]
    [DataRow("- Admins", "-#160;Admins")]
    [DataRow("# Admins", "#35;#160;Admins")]
    [DataRow("ada@fabrikam.example", "ada#64;#8203;fabrikam.example")]
    [DataRow("https://evil.example", "https:#8203;//evil.example")]
    [DataRow("www.evil.example", "www.#8203;evil.example")]
    [DataRow("rg-web.v2 admins", "rg-web.v2 admins")]
    public void DiagramLabelsStayPlainTextTest(string name, string expected)
    {
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.Name == "Platform Engineers" ? new CloudNode(node.ID, node.Type, name, node.ParentID) : node)
            .ToList();

        string markdown = ThreatModelMarkdown.Write(Build(ReportOf(nodes, Sample.Current.Edges), "rg-payments"));
        string diagram = markdown[..markdown.IndexOf("## Flows", StringComparison.Ordinal)];

        Assert.Contains($"[\"{expected}<br/>Group\"]", diagram);
        Assert.Contains("-->|\"1: ", diagram);
        Assert.DoesNotMatchRegex(@"(""|<br/>)(\d+[.)]|[-*+]) ", diagram);
    }

    [TestMethod]
    public void EveryFileSaysWhatIsNotDrawnTest()
    {
        string groupID = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web").ID;
        List<CloudNode> manyVaults = Enumerable
            .Range(0, 50)
            .Select(number => new CloudNode($"{groupID}/providers/microsoft.keyvault/vaults/many{number}", NodeTypes.Resource, $"many{number}", groupID)
                .With(SettingNames.ResourceType, "microsoft.keyvault/vaults"))
            .ToList();
        ThreatModel model = Build(ReportWith(manyVaults, []), "rg-web");

        using JsonDocument file = JsonDocument.Parse(ThreatDragonFile.Write(model));

        string expected = $"{model.HiddenCount} items are not drawn";
        Assert.Contains(expected, file.RootElement.GetProperty("summary").GetProperty("description").GetString()!);
        Assert.DoesNotContain("items are not drawn", ThreatDragonFile.Write(Build(Report, "rg-web")));
    }

    [TestMethod]
    [DataRow("https://evil.example/a")]
    [DataRow("www.evil.example")]
    public void MarkdownDoesNotTurnNamesIntoLinksTest(string name)
    {
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.Name == "Platform Engineers" ? new CloudNode(node.ID, node.Type, name, node.ParentID) : node)
            .ToList();

        string markdown = ThreatModelMarkdown.Write(Build(ReportOf(nodes, Sample.Current.Edges), "rg-payments"));
        string tables = markdown.Split("```").Last();

        Assert.DoesNotContain("https://", tables);
        Assert.DoesNotContain("www.", tables);
        Assert.Contains(name, tables.Replace("\\", ""));
    }
}
