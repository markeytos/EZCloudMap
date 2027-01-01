using System.Text;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Services;
using EZCloudMap.Viewer.Services;

namespace EZCloudMap.Tests;

[TestClass]
public class SnapshotFileTests
{
    private static readonly SampleTenant Sample = new();

    [TestMethod]
    public async Task SnapshotSurvivesBeingStoredTest()
    {
        using MemoryStream file = new(SnapshotSerializer.Serialize(Sample.Current));

        Snapshot stored = await SnapshotSerializer.DeserializeAsync(file);

        Assert.AreEqual(Sample.Current.ScannedAt, stored.ScannedAt);
        CollectionAssert.AreEqual(
            Sample.Current.Coverage.Select(coverage => $"{coverage.Area} {coverage.State}").ToList(),
            stored.Coverage.Select(coverage => $"{coverage.Area} {coverage.State}").ToList()
        );
        Assert.IsEmpty(SnapshotComparer.Compare(new TenantGraph(Sample.Current), new TenantGraph(stored)));
    }

    [TestMethod]
    public async Task SnapshotKeepsWhichItemsWereNotReadTest()
    {
        ScanCoverage coverage = new(ScanAreas.Logging, ScanCoverage.Partial, "", ["/subscriptions/unread"]);
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [coverage], [], []);
        using MemoryStream file = new(SnapshotSerializer.Serialize(snapshot));

        Snapshot stored = await SnapshotSerializer.DeserializeAsync(file);

        Assert.IsFalse(new ScanPlace(ScanAreas.Logging, "/subscriptions/unread").WasReadBy(stored));
        Assert.IsTrue(new ScanPlace(ScanAreas.Logging, "/subscriptions/other").WasReadBy(stored));
    }

    [TestMethod]
    [DataRow("not json")]
    [DataRow("{}")]
    [DataRow("null")]
    [DataRow("{\"schema\":\"ezcloudmap/9.0\",\"nodes\":[],\"edges\":[],\"coverage\":[]}")]
    [DataRow("{\"schema\":\"ezcloudmap/1.0\",\"nodes\":[{\"id\":\"x\"}],\"edges\":[],\"coverage\":[]}")]
    public async Task DeserializeRefusesOtherFilesTest(string content)
    {
        using MemoryStream file = new(Encoding.UTF8.GetBytes(content));

        await Assert.ThrowsExactlyAsync<InvalidDataException>(() => SnapshotSerializer.DeserializeAsync(file));
    }

    [TestMethod]
    public void RedactRemovesEveryNameTest()
    {
        string redacted = Encoding.UTF8.GetString(
            SnapshotSerializer.Serialize(new SnapshotRedactor().Redact(Sample.Current))
        );

        // These names are Microsoft's own, unless the customer made the role or the table.
        List<string> secrets = Sample.Current.Nodes
            .Where(node => node.Type is not (NodeTypes.RootScope or NodeTypes.GraphPermission or NodeTypes.DefenderPlan))
            .Where(node =>
                node.Type is not (NodeTypes.RoleDefinition or NodeTypes.DirectoryRole)
                || node.IsSettingTrue(SettingNames.CustomRole)
            )
            .Where(node => node.Type != NodeTypes.LogTable || node.Name.EndsWith("_CL"))
            .Select(node => node.Name)
            .Concat(["198.51.100", "203.0.113", "192.0.2.44", "10000000-0000", "20000000-0000", "snet-jump", "allow-ssh", "fabrikam"])
            .Distinct()
            .ToList();
        List<string> leaked = secrets
            .Where(secret => redacted.Contains(secret, StringComparison.OrdinalIgnoreCase))
            .ToList();
        CollectionAssert.AreEqual(new List<string>(), leaked);
    }

    [TestMethod]
    public void RedactRemovesNamesThatTheCustomerChoseTest()
    {
        const string Workspace =
            "/subscriptions/s/resourcegroups/g/providers/microsoft.operationalinsights/workspaces/w";
        const string payrollGuid = "5d1e7a52-0000-4000-8000-00000000abcd";
        const string customRoleID = "directory-role:" + payrollGuid;
        const string limitedRoleID = customRoleID + "/limited/administrativeunits/payroll-unit";
        const string builtInRoleID = "directory-role:62e90394-69f5-4237-9190-012177145e10";
        string condition =
            "@Request[Microsoft.Authorization/roleAssignments:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {"
            + payrollGuid
            + "} AND @Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringEquals 'payroll-files'"
            + " AND @Principal[Microsoft.Directory/CustomSecurityAttributes/Id:Payroll_Level] StringEquals 'payroll-high'";
        Snapshot snapshot = new(
            Sample.Current.ScannedAt,
            "tenant",
            "Payroll Inc",
            [new ScanCoverage(ScanAreas.Logging, ScanCoverage.Partial, "payroll failed", ["/subscriptions/payroll"])],
            [
                new CloudNode(Workspace + "/table/payroll_cl", NodeTypes.LogTable, "Payroll_CL"),
                new CloudNode(Workspace + "/table/auditlogs", NodeTypes.LogTable, "AuditLogs"),
                new CloudNode(builtInRoleID, NodeTypes.DirectoryRole, "Global Administrator").With(SettingNames.CustomRole, "false"),
                new CloudNode(customRoleID, NodeTypes.DirectoryRole, "Payroll Helpdesk").With(SettingNames.CustomRole, "true"),
                new CloudNode(limitedRoleID, NodeTypes.DirectoryRole, "Payroll Helpdesk, limited scope")
                    .With(SettingNames.CustomRole, "true")
                    .With(SettingNames.DirectoryScope, "/administrativeUnits/payroll-unit"),
                new CloudNode("conditional-access:1", NodeTypes.ConditionalAccess, "Payroll sign-in")
                    .WithList(SettingNames.PolicyRules, ["users.includeUsers=All", "users.excludeUsers=" + payrollGuid,
                        "devices.deviceFilter.rule=device.displayName -eq payroll-pc"]),
            ],
            [
                new CloudEdge("entra:a", customRoleID, EdgeKinds.DirectoryRole, "Payroll Helpdesk"),
                new CloudEdge("entra:a", limitedRoleID, EdgeKinds.DirectoryRole, "Payroll Helpdesk, limited scope"),
                new CloudEdge("entra:a", "/", EdgeKinds.Role, "Owner")
                    .With(SettingNames.RoleDefinitionID, "role:owner")
                    .With(SettingNames.Condition, condition),
            ]
        );

        string redacted = Encoding.UTF8.GetString(SnapshotSerializer.Serialize(new SnapshotRedactor().Redact(snapshot)));

        Assert.DoesNotContain("payroll", redacted, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(payrollGuid, redacted, StringComparison.OrdinalIgnoreCase);
        List<string> kept =
        [
            "AuditLogs", "Global Administrator", builtInRoleID, "users.includeUsers=All", "users.excludeUsers=",
            "Microsoft.Authorization/roleAssignments:RoleDefinitionId",
        ];
        kept.ForEach(publicText => Assert.Contains(publicText, redacted));
    }

    [TestMethod]
    [DataRow("/subscriptions/s/resourcegroups/microsoft.contoso.prod", "contoso")]
    [DataRow("/subscriptions/s/resourcegroups/providers/providers/microsoft.keyvault/vaults/contoso", "contoso")]
    [DataRow("/subscriptions/s/resourcegroups/g/providers/microsoft.keyvault/vaults/providers/secrets/contoso", "contoso")]
    public void RedactHidesEveryNameInAnIDTest(string nodeID, string secret)
    {
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [], [new CloudNode(nodeID, NodeTypes.Resource, "n")], []);

        string redactedID = new SnapshotRedactor().Redact(snapshot).Nodes.Single().ID;

        Assert.DoesNotContain(secret, redactedID);
        Assert.AreEqual(nodeID.Count(letter => letter == '/'), redactedID.Count(letter => letter == '/'));
        Assert.StartsWith("/subscriptions/id-", redactedID);
    }

    [TestMethod]
    [DataRow("0.0.0.0-203.0.113.77", "0.0.0.0-202.255.255.255")]
    [DataRow("198.51.100.1-255.255.255.255", "199.0.0.0-255.255.255.255")]
    [DataRow("20.1.2.3/8", "20.0.0.0-20.255.255.255")]
    [DataRow("2600:1:2:3::-3000::5", "2601::-2fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    [DataRow("0.0.0.0-255.255.255.255", "0.0.0.0/0")]
    [DataRow("0.0.0.0-0.0.0.0", "0.0.0.0-0.0.0.0")]
    [DataRow("0.0.0.0-0.0.5.77", null)]
    [DataRow("20.1.0.0-21.254.255.255", null)]
    [DataRow("198.51.100.0/24", null)]
    public void RedactKeepsOnlyTheSizeOfWideRangesTest(string range, string? expected)
    {
        CloudNode server = new CloudNode("/subscriptions/s/r", NodeTypes.Resource, "sql").WithList(SettingNames.AllowedIPRanges, [range]);
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [], [server], []);

        string redactedRange = new SnapshotRedactor().Redact(snapshot).Nodes.Single().GetList(SettingNames.AllowedIPRanges).First();

        if (expected == null)
        {
            Assert.StartsWith("address-", redactedRange);
            return;
        }
        Assert.AreEqual(expected, redactedRange);
    }

    [TestMethod]
    public void RedactFollowsRulesOfManyMachinesWithoutComparingThemAllTest()
    {
        // Every rule reaches every machine. Listing the machines in each rule would take 160 million entries.
        List<CloudNode> nodes = Enumerable.Range(0, 10000)
            .Select(number => new CloudNode("/subscriptions/s/nic" + number, NodeTypes.Resource, "nic" + number)
                .WithList(NetworkExposureFinder.PrivateIPsList, [$"172.16.{number / 250}.{number % 250}"]))
            .ToList();
        string ruleText = new InboundRule(100, true, "tcp", ["*"], ["22"], "rule", ["172.16.0.0/16"]).ToText();
        nodes.Add(new CloudNode("/subscriptions/s/nsg", NodeTypes.Resource, "nsg")
            .WithList(SettingNames.InboundRules, Enumerable.Repeat(ruleText, 16000).ToList()));
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [], nodes, []);

        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        InboundRule rule = InboundRule.FromText(redacted.Nodes.Last().GetList(SettingNames.InboundRules)[0])!;
        Assert.AreEqual("10.0.0.1-10.0.39.56", rule.Destinations.Single());
    }

    [TestMethod]
    [DataRow(@"(@Resource[a:path] StringLike 'O\'Brien merger/*' AND @Resource[a:name] StringEquals 'projectfalcon')")]
    [DataRow("(@Resource[a:path] StringLike 'O'Brien merger/*' AND @Resource[a:name] StringEquals 'projectfalcon')")]
    public void RedactHidesAConditionWithUnclearQuotesTest(string condition)
    {
        CloudEdge role = new CloudEdge("entra:a", "/subscriptions/s", EdgeKinds.Role, "Reader").With(SettingNames.Condition, condition);
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [], [], [role]);

        string redacted = new SnapshotRedactor().Redact(snapshot).Edges.Single().Settings[SettingNames.Condition];

        Assert.StartsWith("condition-", redacted);
    }

    [TestMethod]
    [DataRow("SigninLogs", "SigninLogs | where ResultType != 0", true)]
    [DataRow("Payroll_CL", "Payroll_CL | take 1", true)]
    [DataRow("SigninLogs", "SecurityEvent | take 1", false)]
    public void RedactKeepsWhichTablesHaveGoneSilentTest(string table, string query, bool isSilent)
    {
        const string workspaceID = "/subscriptions/s/resourcegroups/g/providers/microsoft.operationalinsights/workspaces/w";
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T",
            new List<string> { ScanAreas.LogTables, ScanAreas.Sentinel, ScanAreas.Resources }
                .Select(area => new ScanCoverage(area, ScanCoverage.Complete, "")).ToList(),
            [
                new CloudNode(workspaceID, NodeTypes.Resource, "w").With(SettingNames.SentinelEnabled, "true")
                    .With(SettingNames.ResourceType, ResourceTypes.LogWorkspace),
                new CloudNode(workspaceID + "/sentinel-rule/r", NodeTypes.SentinelRule, "r", workspaceID)
                    .With(SettingNames.Enabled, "true").With(SettingNames.Query, query),
                new CloudNode(workspaceID + "/table/t", NodeTypes.LogTable, table, workspaceID)
                    .With(SettingNames.LastRow, Sample.Current.ScannedAt.AddDays(-4).ToString("O")),
            ], []);

        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        Assert.AreEqual(isSilent, IsAnyTableSilent(snapshot));
        Assert.AreEqual(isSilent, IsAnyTableSilent(redacted));
        Assert.DoesNotContain("Payroll", Encoding.UTF8.GetString(SnapshotSerializer.Serialize(redacted)));
    }

    [TestMethod]
    public void RedactKeepsATableThatNeverHadRowsSilentTest()
    {
        const string workspaceID = "/subscriptions/s/resourcegroups/g/providers/microsoft.operationalinsights/workspaces/w";
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T",
            new List<string> { ScanAreas.LogTables, ScanAreas.Sentinel, ScanAreas.Resources }
                .Select(area => new ScanCoverage(area, ScanCoverage.Complete, "")).ToList(),
            [
                new CloudNode(workspaceID, NodeTypes.Resource, "w").With(SettingNames.SentinelEnabled, "true")
                    .With(SettingNames.ResourceType, ResourceTypes.LogWorkspace),
                new CloudNode(workspaceID + "/sentinel-rule/r", NodeTypes.SentinelRule, "r", workspaceID)
                    .With(SettingNames.Enabled, "true").With(SettingNames.Query, "SigninLogs | take 1"),
            ], []);

        Assert.IsTrue(IsAnyTableSilent(snapshot));
        Assert.IsTrue(IsAnyTableSilent(new SnapshotRedactor().Redact(snapshot)));
    }

    private static bool IsAnyTableSilent(Snapshot snapshot)
    {
        return new BlindSpotAnalyzer(new TenantGraph(snapshot)).Analyze()
            .Quietened.Any(blindSpot => blindSpot.Title.EndsWith("is silent"));
    }

    [TestMethod]
    public void RedactKeepsRolesConnectedTest()
    {
        CloudNode customRole = new CloudNode("directory-role:mine/limited/app1", NodeTypes.DirectoryRole, "Mine")
            .With(SettingNames.CustomRole, "true");
        CloudEdge holder = new("entra:a", customRole.ID, EdgeKinds.DirectoryRole, "Mine");
        Snapshot snapshot = new(Sample.Current.ScannedAt, "t", "T", [], [customRole], [holder]);

        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        Assert.AreEqual(redacted.Nodes.Single().ID, redacted.Edges.Single().To);
        Assert.AreEqual(redacted.Nodes.Single().Name, redacted.Edges.Single().Label);
    }

    [TestMethod]
    public void RedactKeepsTheFindingsTest()
    {
        TenantReport open = new(Sample.Current, null, []);
        TenantReport redacted = new(new SnapshotRedactor().Redact(Sample.Current), null, []);

        List<string> openFindings = open.Findings.Select(finding => $"{finding.Severity} {finding.Area}").Order().ToList();
        List<string> redactedFindings = redacted.Findings.Select(finding => $"{finding.Severity} {finding.Area}").Order().ToList();
        CollectionAssert.AreEqual(openFindings, redactedFindings);
        Assert.AreEqual(open.BlindSpots.Count, redacted.BlindSpots.Count);
    }

    [TestMethod]
    public void OpenBaselineRefusesSnapshotsThatDontFitTest()
    {
        TenantState tenantState = new();
        Assert.ThrowsExactly<InvalidDataException>(() => tenantState.OpenBaseline(Sample.Baseline));

        tenantState.OpenCurrent(Sample.Baseline);
        Assert.ThrowsExactly<InvalidDataException>(() => tenantState.OpenBaseline(Sample.Current));

        tenantState.OpenCurrent(Sample.Current);
        tenantState.OpenBaseline(Sample.Baseline);
        Assert.HasCount(8, tenantState.Report!.Changes);
    }

    [TestMethod]
    public void OpenCurrentForgetsTheSampleTest()
    {
        TenantState tenantState = new();
        tenantState.OpenSample();

        tenantState.OpenCurrent(Sample.Current);

        Assert.IsFalse(tenantState.IsSample);
        Assert.AreEqual(0, tenantState.TrustedCACount);
        Assert.IsNull(tenantState.Report!.Baseline);
    }
}
