using System.Net;
using System.Text;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Samples;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class MonitorTests
{
    private readonly InMemoryMonitorStore _store = new();
    private readonly FakeRunLock _runLock = new();
    private readonly FakeAzureReader _reader = FakeTenant.Create();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero));
    private readonly ListLogger<MonitorManager> _logger = new();
    private readonly MonitorManager _monitorManager;

    public MonitorTests()
    {
        _monitorManager = FakeMonitor.Create(_store, _runLock, _reader, _clock, _logger);
    }

    private async Task RunNextHourAsync()
    {
        _clock.Advance(TimeSpan.FromHours(1));
        await _monitorManager.RunAsync(CancellationToken.None);
    }

    private void RemoveNewMember()
    {
        _reader.Answer(
            "/beta/groups/group2/members",
            """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]"""
        );
    }

    private int CountLostViews(string area)
    {
        return _logger.Messages.Count(message => message.StartsWith($"{MonitorManager.LostViewMessage} of {area}"));
    }

    private async Task<string> GetOnlyChangeKeyAsync()
    {
        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        return status.ChangeActors.Single().ChangeKey;
    }

    private void AddNewMember()
    {
        _reader.Answer(
            "/beta/groups/group2/members",
            """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"},{"@odata.type":"#microsoft.graph.user","id":"user2","displayName":"Eve\r\nFAKE"}]"""
        );
        _reader.Answer(
            "getByIds",
            """
            [{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"},
             {"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","accountEnabled":true},
             {"@odata.type":"#microsoft.graph.user","id":"user2","displayName":"Eve\r\nFAKE","accountEnabled":true}]
            """
        );
    }

    private static string MakeAssignment(string principalID, string principalType, string scopeID, string condition = "null")
    {
        return $$$"""{"id":"{{{principalID}}}","properties":{"principalId":"{{{principalID}}}","principalType":"{{{principalType}}}","scope":"{{{scopeID}}}","condition":{{{condition}}},"roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/owner1"}}""";
    }

    private void AnswerAssignments(string newAssignment)
    {
        List<string> assignments =
        [
            MakeAssignment("group1", "Group", FakeTenant.SubscriptionID), MakeAssignment("gone1", "User", "/"), newAssignment,
        ];
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{string.Join(",", assignments)}]");
    }

    private List<string> GetAlerts()
    {
        return _logger.Messages.Where(message => message.StartsWith(MonitorManager.ChangeMessage)).ToList();
    }

    [TestMethod]
    public async Task RunMakesTheFirstScanTheBaselineTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);

        MonitorStatus status = await _monitorManager.GetStatusAsync("ada", false, CancellationToken.None);
        Assert.AreEqual(_clock.GetUtcNow(), status.LastScan);
        Assert.AreEqual(_clock.GetUtcNow(), status.Baseline!.ScannedAt);
        Assert.IsEmpty(GetAlerts());
        Assert.IsTrue(_logger.Messages.Any(message => message.StartsWith(MonitorManager.ScanDoneMessage)));
    }

    [TestMethod]
    public async Task RunReportsAChangeOnceTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        AddNewMember();

        await RunNextHourAsync();
        await RunNextHourAsync();

        string alert = GetAlerts().Single();
        Assert.Contains("joined Inner", alert);
        Assert.IsFalse(alert.Contains('\n'), "A name must not be able to start a new log line.");
    }

    [TestMethod]
    public async Task RunKeepsWatchingWhatIsNewerThanTheBaselineTest()
    {
        _reader.Answer(
            "getByIds",
            """
            [{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"},
             {"@odata.type":"#microsoft.graph.group","id":"group3","displayName":"New"},
             {"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","accountEnabled":true}]
            """
        );
        await RunNextHourAsync();
        AnswerAssignments(MakeAssignment("group3", "Group", FakeTenant.SubscriptionID, "\"only Reader\""));
        await RunNextHourAsync();
        Assert.HasCount(1, GetAlerts());

        _reader.Answer(
            "/beta/groups/group3/members",
            """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]"""
        );
        await RunNextHourAsync();
        Assert.HasCount(2, GetAlerts());
        StringAssert.Contains(GetAlerts()[1], " joined ");

        AnswerAssignments(MakeAssignment("group3", "Group", FakeTenant.SubscriptionID));
        await RunNextHourAsync();
        Assert.HasCount(3, GetAlerts());
        StringAssert.Contains(GetAlerts()[2], "The condition was removed");

        await RunNextHourAsync();
        Assert.HasCount(3, GetAlerts());
        StringAssert.Contains(await GetOnlyChangeKeyAsync(), "group3");
    }

    [TestMethod]
    public async Task RunSaysWhenANewVaultIsOpenedLaterTest()
    {
        await RunNextHourAsync();
        string vaults = """
            [{"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.KeyVault/vaults/KV2","name":"KV2","type":"microsoft.keyvault/vaults","location":"westeurope",
              "properties":{"enableRbacAuthorization":true,"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Deny"}}}]
            """;
        _reader.Answer("resources | where type in~", vaults);
        await RunNextHourAsync();
        int earlierCount = GetAlerts().Count;

        _reader.Answer("resources | where type in~", vaults.Replace("Deny", "Allow"));
        await RunNextHourAsync();

        List<string> newAlerts = GetAlerts().Skip(earlierCount).ToList();
        Assert.HasCount(1, newAlerts);
        StringAssert.Contains(newAlerts[0], "High. KV2 can now be reached from anywhere");
    }

    [TestMethod]
    public async Task RunGoesOnWhenTheLastScanCannotBeOpenedTest()
    {
        await RunNextHourAsync();
        await RunNextHourAsync();
        string lastScan = _store.Records.Keys.Last(name => name.StartsWith("scans/"));
        _store.Records.Remove(lastScan);

        await RunNextHourAsync();

        Assert.AreEqual(1, _logger.Messages.Count(message => message.Contains("The last scan can’t be opened")));
        Assert.AreEqual(3, _logger.Messages.Count(message => message.StartsWith(MonitorManager.ScanDoneMessage)));
    }

    [TestMethod]
    public async Task RunSeesANewOwnerAboveTheSubscriptionsDespiteAnUnreadOneTest()
    {
        _reader.Answer("resourcecontainers", """
            [{"id":"/subscriptions/AAAA","name":"prod","type":"microsoft.resources/subscriptions","tenantId":"t1"},
             {"id":"/subscriptions/BBBB","name":"other","type":"microsoft.resources/subscriptions","tenantId":"t1"},
             {"id":"/subscriptions/AAAA/resourceGroups/RG1","name":"RG1","type":"microsoft.resources/subscriptions/resourcegroups","tenantId":"t1"}]
            """);
        _reader.Fail("/subscriptions/bbbb/providers/Microsoft.Authorization/roleAssignments", HttpStatusCode.Forbidden);
        await RunNextHourAsync();
        await RunNextHourAsync();

        AnswerAssignments(MakeAssignment("user1", "User", "/"));
        await RunNextHourAsync();

        StringAssert.Contains(GetAlerts().Single(), "Critical");
    }

    [TestMethod]
    public async Task RunStopsWaitingWhenSomethingElseFailsInEveryScanTest()
    {
        for (int scanIndex = 0; scanIndex < 6; scanIndex++)
        {
            Assert.IsNull((await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None)).Baseline);
            _reader.StopFailing();
            _reader.Fail($"/beta/groups/group{scanIndex % 2 + 1}/owners", HttpStatusCode.ServiceUnavailable);
            await RunNextHourAsync();
        }

        Assert.IsNotNull((await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None)).Baseline);
    }

    [TestMethod]
    public async Task RunGivesTheFirstReadableScanASecondLookTest()
    {
        _reader.Fail("/v1.0/servicePrincipals", HttpStatusCode.Forbidden);
        for (int scanIndex = 0; scanIndex < 6; scanIndex++)
        {
            await RunNextHourAsync();
        }
        _reader.StopFailing();
        _reader.Fail("/beta/groups/group2/members", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        Assert.IsNull((await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None)).Baseline);

        _reader.StopFailing();
        await RunNextHourAsync();

        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.IsNotNull(status.Baseline);
        Assert.IsEmpty(status.UnwatchedAreas!);
    }

    [TestMethod]
    public async Task RunFollowsADeletedAccountThatComesBackTest()
    {
        void AnswerRestoredAccount(string isEnabled)
        {
            _reader.Answer(
                "getByIds",
                $$$"""
                [{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"},
                 {"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","userType":"Guest","accountEnabled":true},
                 {"@odata.type":"#microsoft.graph.user","id":"gone1","userPrincipalName":"gone@tiny.example","accountEnabled":{{{isEnabled}}}}]
                """
            );
        }
        await RunNextHourAsync();
        AnswerRestoredAccount("false");
        await RunNextHourAsync();
        StringAssert.Contains(GetAlerts().Single(), "Low. gone@tiny.example was restored");

        AnswerRestoredAccount("true");
        await RunNextHourAsync();
        _reader.Fail("getByIds", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(2, GetAlerts());
        StringAssert.Contains(GetAlerts()[1], "High. gone@tiny.example was restored");
    }

    [TestMethod]
    public async Task RunReportsADeletedGroupThatStillHasARoleTest()
    {
        await RunNextHourAsync();
        _reader.Answer("getByIds", """[{"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","userType":"Guest","accountEnabled":true}]""");
        await RunNextHourAsync();

        StringAssert.Contains(GetAlerts().Single(), "Low. Outer was deleted");
        string changeKey = (await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None)).ChangeActors.Single().ChangeKey;
        await _monitorManager.ApproveChangeAsync(new ApprovalRequest(changeKey, "expected"), "ada", CancellationToken.None);

        // Without its role, this scan doesn't find the group at all.
        _reader.Answer("microsoft.authorization/roleassignments", "[]");
        _reader.Fail("Microsoft.Authorization/roleAssignments?", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();
        Assert.HasCount(1, GetAlerts());
        Assert.HasCount(1, await _monitorManager.ReadApprovalsAsync(CancellationToken.None));
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("getByIds")]
    [DataRow("Microsoft.Authorization/roleAssignments?")]
    public async Task RunReportsAnAccountThatWasDeletedAndRestoredSinceTheBaselineTest(string failingRead)
    {
        const string guest = """{"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","userType":"Guest","accountEnabled":true}""";
        const string groups = """{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"}""";
        await RunNextHourAsync();
        _reader.Answer("getByIds", $"[{groups}]");
        await RunNextHourAsync();
        if (failingRead != "")
        {
            _reader.Fail(failingRead, HttpStatusCode.ServiceUnavailable);
            await RunNextHourAsync();
            _reader.StopFailing();
        }
        _reader.Answer("getByIds", $"[{groups},{guest}]");
        await RunNextHourAsync();
        await RunNextHourAsync();

        Assert.HasCount(2, GetAlerts());
        StringAssert.Contains(GetAlerts()[0], "Low. ada@tiny.example was deleted");
        StringAssert.Contains(GetAlerts()[1], "High. ada@tiny.example was restored");
    }

    [TestMethod]
    public async Task RunReportsARestoredGroupWhoseMembersCannotBeReadTest()
    {
        const string guest = """{"@odata.type":"#microsoft.graph.user","id":"user1","userPrincipalName":"ada@tiny.example","userType":"Guest","accountEnabled":true}""";
        const string groups = """{"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"}""";
        await RunNextHourAsync();
        _reader.Answer("getByIds", $"[{guest}]");
        await RunNextHourAsync();
        _reader.Answer("getByIds", $"[{groups},{guest}]");
        _reader.Fail("/beta/groups/group1/members", HttpStatusCode.Forbidden);
        await RunNextHourAsync();
        await RunNextHourAsync();

        Assert.HasCount(2, GetAlerts());
        StringAssert.Contains(GetAlerts()[1], "High. Outer was restored");
    }

    [TestMethod]
    public async Task RunReportsReturningAccessDespiteAnUnreadFirewallTest()
    {
        const string groupRole = """{"id":"ra1","properties":{"principalId":"group1","principalType":"Group","scope":"/subscriptions/aaaa","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/owner1"} }""";
        string otherRole = groupRole.Replace("ra1", "ra9").Replace("group1", "user1").Replace("\"Group\"", "\"User\"");
        const string inner = """{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"}""";
        _reader.Answer("microsoft.authorization/roleassignments", "[]");
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{groupRole},{otherRole}]");
        _reader.Answer("/beta/groups/group1/members", $"[{inner}]");
        await RunNextHourAsync();
        _reader.Answer("resources | where type in~", """[{"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.Sql/servers/sql1","name":"sql1","type":"microsoft.sql/servers","properties":{"publicNetworkAccess":"Enabled"}}]""");
        _reader.Fail("/firewallRules", HttpStatusCode.Forbidden);
        _reader.Answer("/beta/groups/group1/members", $$"""[{{inner}},{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]""");
        await RunNextHourAsync();
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{otherRole}]");
        await RunNextHourAsync();
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{groupRole},{otherRole}]");
        await RunNextHourAsync();

        Assert.AreEqual(2, GetAlerts().Count(alert => alert.Contains("joined Outer")));
    }

    [TestMethod]
    public async Task RunDoesNotRepeatAnOwnerWhenRolesCouldNotBeReadTest()
    {
        const string appRole = """{"id":"ra3","properties":{"principalId":"foreign1","principalType":"ServicePrincipal","scope":"/subscriptions/aaaa","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/owner1"} }""";
        _reader.Answer("microsoft.authorization/roleassignments", "[]");
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{appRole}]");
        _reader.Answer("/v1.0/servicePrincipals?$expand=owners", """[{"id":"foreign1","owners":[]}]""");
        await RunNextHourAsync();
        _reader.Answer("/v1.0/servicePrincipals?$expand=owners", """[{"id":"foreign1","owners":[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]}]""");
        await RunNextHourAsync();
        StringAssert.Contains(GetAlerts().Single(), "became an owner");

        _reader.Fail("Microsoft.Authorization/roleAssignments?", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(1, GetAlerts());
    }

    [TestMethod]
    public async Task RunDoesNotReportAnAppInAGroupWhenRolesCouldNotBeReadTest()
    {
        _reader.Answer("microsoft.authorization/roleassignments", "[]");
        _reader.Answer("/beta/groups/group1/members", """[{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"}]""");
        await RunNextHourAsync();
        _reader.Answer("/beta/groups/group1/members", """[{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"},{"@odata.type":"#microsoft.graph.servicePrincipal","id":"foreign1","displayName":"Some app"}]""");
        await RunNextHourAsync();
        Assert.HasCount(2, GetAlerts());

        _reader.Fail("Microsoft.Authorization/roleAssignments?", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(2, GetAlerts());
    }

    [TestMethod]
    [DataRow(false, 0)]
    [DataRow(true, 2)]
    public async Task RunDoesNotReportAnAppWhenItsRolesCouldNotBeReadTest(bool isNewerThanBaseline, int expectedCount)
    {
        const string groupRole = """{"id":"ra1","properties":{"principalId":"group1","principalType":"Group","scope":"/subscriptions/aaaa","roleDefinitionId":"/providers/Microsoft.Authorization/roleDefinitions/owner1"} }""";
        string appRole = groupRole.Replace("ra1", "ra3").Replace("group1", "foreign1").Replace("\"Group\"", "\"ServicePrincipal\"");
        _reader.Answer("microsoft.authorization/roleassignments", "[]");
        _reader.Answer("Microsoft.Authorization/roleAssignments?", isNewerThanBaseline ? $"[{groupRole}]" : $"[{groupRole},{appRole}]");
        await RunNextHourAsync();
        _reader.Answer("Microsoft.Authorization/roleAssignments?", $"[{groupRole},{appRole}]");
        await RunNextHourAsync();
        Assert.HasCount(expectedCount, GetAlerts());

        _reader.Fail("Microsoft.Authorization/roleAssignments?", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(expectedCount, GetAlerts());
    }

    [TestMethod]
    public async Task RunSaysWhenItLosesSightOfAnAreaTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        _reader.Fail("Microsoft.Authorization/roleAssignments", HttpStatusCode.Forbidden);

        await RunNextHourAsync();
        await RunNextHourAsync();

        Assert.AreEqual(1, CountLostViews("Azure roles"));
        Assert.IsEmpty(GetAlerts());
    }

    [TestMethod]
    public async Task RunSaysWhichAreasTheFirstScanMissedTest()
    {
        _reader.Fail("conditionalAccess/policies", HttpStatusCode.Forbidden);
        await _monitorManager.RunAsync(CancellationToken.None);
        Assert.AreEqual(1, CountLostViews("Conditional Access"));

        _reader.StopFailing();
        await RunNextHourAsync();

        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.Contains("baseline", status.UnwatchedAreas.Single(coverage => coverage.Area == "Conditional Access").Detail);
        Assert.AreEqual(2, CountLostViews("Conditional Access"), "The baseline still lacks it, and that needs another fix.");
        await RunNextHourAsync();
        Assert.AreEqual(2, CountLostViews("Conditional Access"));
    }

    [TestMethod]
    public async Task RunDoesNotTakeAPassingFailureAsNormalTest()
    {
        _reader.Fail("/beta/groups/", HttpStatusCode.ServiceUnavailable);
        await _monitorManager.RunAsync(CancellationToken.None);
        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.IsNull(status.Baseline);
        CollectionAssert.AreEqual(new List<string> { "Entra users and groups" }, status.WaitingForAccess);

        _reader.StopFailing();
        await RunNextHourAsync();
        AddNewMember();
        await RunNextHourAsync();

        Assert.HasCount(1, GetAlerts());
    }

    [TestMethod]
    public async Task RunStartsWatchingWhenAGapStaysTest()
    {
        _reader.Fail("/beta/groups/group1/owners", HttpStatusCode.Forbidden);
        await _monitorManager.RunAsync(CancellationToken.None);
        await RunNextHourAsync();

        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.AreEqual(_clock.GetUtcNow(), status.Baseline!.ScannedAt);
        Assert.AreEqual(1, CountLostViews("Entra users and groups"));
    }

    [TestMethod]
    public async Task RunReportsAnotherGapInTheSameAreaTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        _reader.Fail("/beta/groups/group1/owners", HttpStatusCode.Forbidden);
        await RunNextHourAsync();
        await RunNextHourAsync();
        Assert.AreEqual(1, CountLostViews("Entra users and groups"));

        _reader.Fail("/beta/groups/group2/members", HttpStatusCode.Forbidden);
        await RunNextHourAsync();
        await RunNextHourAsync();

        Assert.AreEqual(2, CountLostViews("Entra users and groups"));
    }

    [TestMethod]
    public async Task RunReportsAReturningChangeDespiteAnotherGapTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        _reader.Fail("/beta/groups/group1/owners", HttpStatusCode.Forbidden);
        AddNewMember();
        await RunNextHourAsync();
        RemoveNewMember();
        await RunNextHourAsync();
        AddNewMember();
        await RunNextHourAsync();

        Assert.HasCount(2, GetAlerts());
    }

    [TestMethod]
    [DataRow("directory/roleEligibilityScheduleInstances", """[{"principalId":"user1","roleDefinitionId":"ga","directoryScopeId":"/"}]""")]
    [DataRow("microsoft.aadiam/diagnosticSettings", """[{"id":"/providers/microsoft.aadiam/diagnosticSettings/send","name":"send","properties":{"workspaceId":"/subscriptions/x","logs":[{"category":"AuditLogs","enabled":true}]}}]""")]
    [DataRow("/applications/obj1/owners", """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]""")]
    public async Task RunReportsAChangeOnceWhenItsOwnAreaGoesAwayTest(string path, string newAnswer)
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        _reader.Answer(path, newAnswer);
        await RunNextHourAsync();
        Assert.HasCount(1, GetAlerts());

        _reader.Fail(path, HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(1, GetAlerts());
    }

    [TestMethod]
    public async Task ApproveBaselineOnlyTakesGapsThatAreAcceptedTest()
    {
        _reader.Fail("conditionalAccess/policies", HttpStatusCode.Forbidden);
        await _monitorManager.RunAsync(CancellationToken.None);
        DateTimeOffset scannedAt = _clock.GetUtcNow();
        _clock.Advance(TimeSpan.FromMinutes(1));
        _logger.Messages.Clear();

        MonitorRequestException refusal = await Assert.ThrowsExactlyAsync<MonitorRequestException>(() =>
            _monitorManager.ApproveBaselineAsync(new BaselineApprovalRequest(scannedAt), "ada", CancellationToken.None)
        );
        Assert.Contains("Conditional Access", refusal.Message);

        await _monitorManager.ApproveBaselineAsync(new BaselineApprovalRequest(scannedAt, true), "ada", CancellationToken.None);
        Assert.AreEqual(1, CountLostViews("Conditional Access"));
        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.AreEqual("ada", status.Baseline!.ApprovedBy);
    }

    [TestMethod]
    public async Task RunWaitsForAccessBeforeItKeepsABaselineTest()
    {
        // Without any role, Azure lists nothing and Graph refuses, except for the tenant's own name.
        FakeAzureReader emptyReader = new FakeAzureReader()
            .Answer("/v1.0/organization", """[{"id":"t1","displayName":"Tiny"}]""")
            .Fail("/v1.0/servicePrincipals", HttpStatusCode.Forbidden)
            .Fail("/v1.0/applications", HttpStatusCode.Forbidden)
            .Fail("directory/role", HttpStatusCode.Forbidden)
            .Fail("getByIds", HttpStatusCode.Forbidden);
        MonitorManager waitingManager = FakeMonitor.Create(_store, _runLock, emptyReader, _clock, _logger);

        await waitingManager.RunAsync(CancellationToken.None);
        _clock.Advance(TimeSpan.FromHours(1));
        await waitingManager.RunAsync(CancellationToken.None);

        MonitorOverview status = await waitingManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.IsNull(status.Baseline);
        CollectionAssert.IsSubsetOf(
            new List<string> { "Azure resources", "Azure roles", "Entra roles" }, status.WaitingForAccess
        );
        Assert.AreEqual(1, _logger.Messages.Count(message => message.StartsWith(MonitorManager.LostViewMessage)));
        Assert.AreEqual(2, _logger.Messages.Count(message =>
            message.StartsWith(MonitorManager.ScanDoneMessage) && message.Contains("Access is missing")
        ));
        await Assert.ThrowsExactlyAsync<MonitorRequestException>(() => waitingManager.ApproveBaselineAsync(
            new BaselineApprovalRequest(_clock.GetUtcNow(), acceptIncompleteAreas: true), "ada", CancellationToken.None
        ));

        await RunNextHourAsync();

        status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.AreEqual(_clock.GetUtcNow(), status.Baseline!.ScannedAt);
        Assert.IsEmpty(status.WaitingForAccess);
        Assert.IsEmpty(GetAlerts());
        AddNewMember();
        await RunNextHourAsync();
        Assert.HasCount(1, GetAlerts());
    }

    [TestMethod]
    [DataRow("directory/roleAssignments", "Entra roles")]
    [DataRow("/v1.0/applications?", "Entra apps and certificates")]
    public async Task RunWaitsForEachCoreAreaTest(string deniedPath, string area)
    {
        _reader.Fail(deniedPath, HttpStatusCode.Forbidden);
        if (area == "Entra apps and certificates")
        {
            _reader.Fail("/v1.0/servicePrincipals", HttpStatusCode.Forbidden);
        }

        await _monitorManager.RunAsync(CancellationToken.None);

        MonitorOverview status = await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        Assert.IsNull(status.Baseline);
        CollectionAssert.Contains(status.WaitingForAccess, area);
    }

    [TestMethod]
    public async Task RunDoesNotRepeatAlertsWhenAnAreaComesBackTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        AddNewMember();
        await RunNextHourAsync();

        for (int round = 0; round < 3; round++)
        {
            _reader.Fail("/beta/groups/", HttpStatusCode.ServiceUnavailable);
            await RunNextHourAsync();
            _reader.StopFailing();
            await RunNextHourAsync();
        }

        Assert.HasCount(1, GetAlerts());
        Assert.AreEqual(3, CountLostViews("Entra users and groups"));
    }

    [TestMethod]
    public async Task ApproveChangeEndsWhenTheChangeGoesAwayTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        AddNewMember();
        await RunNextHourAsync();
        ApprovalRequest request = new(await GetOnlyChangeKeyAsync(), " new hire ");

        ChangeApproval approval = await _monitorManager.ApproveChangeAsync(request, "ada", CancellationToken.None);
        await RunNextHourAsync();

        Assert.AreEqual("new hire", approval.Reason);
        Assert.AreEqual("ada", approval.ApprovedBy);
        Assert.HasCount(1, await _monitorManager.ReadApprovalsAsync(CancellationToken.None));
        Assert.HasCount(1, GetAlerts());

        RemoveNewMember();
        await RunNextHourAsync();
        Assert.IsEmpty(await _monitorManager.ReadApprovalsAsync(CancellationToken.None));

        _clock.Advance(TimeSpan.FromDays(90));
        AddNewMember();
        await RunNextHourAsync();
        Assert.HasCount(2, GetAlerts());
        Assert.IsEmpty(await _monitorManager.ReadApprovalsAsync(CancellationToken.None));
    }

    [TestMethod]
    public async Task ApproveChangeIsRememberedUntilTheNextBaselineTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        AddNewMember();
        await RunNextHourAsync();
        ApprovalRequest request = new(await GetOnlyChangeKeyAsync(), "new hire");
        await _monitorManager.ApproveChangeAsync(request, "ada", CancellationToken.None);
        _reader.Fail("/beta/groups/", HttpStatusCode.ServiceUnavailable);
        await RunNextHourAsync();
        _reader.StopFailing();
        await RunNextHourAsync();

        Assert.HasCount(1, await _monitorManager.ReadApprovalsAsync(CancellationToken.None));
        Assert.HasCount(1, GetAlerts());

        BaselineApprovalRequest baselineRequest = new(_clock.GetUtcNow(), acceptIncompleteAreas: true);
        await _monitorManager.ApproveBaselineAsync(baselineRequest, "ada", CancellationToken.None);
        Assert.IsEmpty(await _monitorManager.ReadApprovalsAsync(CancellationToken.None));
        await RunNextHourAsync();
        Assert.HasCount(1, GetAlerts());
    }

    [TestMethod]
    public async Task RunSkipsWhileAnotherOneIsRunningTest()
    {
        _runLock.IsHeld = true;
        await _monitorManager.RunAsync(CancellationToken.None);
        Assert.IsEmpty(_store.Records);
        Assert.IsFalse(_logger.Messages.Any(message => message.StartsWith(MonitorManager.ScanDoneMessage)));

        _runLock.IsHeld = false;
        await _monitorManager.RunAsync(CancellationToken.None);
        Assert.IsFalse(_runLock.IsHeld, "A finished run must give the lock back.");
        Assert.IsTrue(_logger.Messages.Any(message => message.StartsWith(MonitorManager.ScanDoneMessage)));
    }

    [TestMethod]
    public async Task RunAlertsWhenTheActorLookupFailsTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        AddNewMember();
        _reader.Fail("auditLogs", HttpStatusCode.Forbidden);

        await RunNextHourAsync();

        string alert = GetAlerts().Single();
        Assert.Contains("Who: Unknown. The Entra audit log needs the permission AuditLog.Read.All.", alert);
        Assert.AreEqual("Medium", alert.Split(". ")[1], "The alert rule reads the severity from here.");
    }

    [TestMethod]
    public async Task RunRefusesToStartOverWhenNoBaselineCanBeReadTest()
    {
        FakeBlobService blobService = new();
        blobService.Contents["baselines/2026"] = Encoding.UTF8.GetBytes("{}");
        HistoryKeyResolver keyResolver = new(EncryptionKeyAddress.FromText(FakeKeyVault.KeyURL), new FakeKeyVault());
        MonitorManager monitorManager = FakeMonitor.Create(
            new BlobMonitorStore(blobService.CreateContainer(), keyResolver), _runLock, _reader, _clock, _logger
        );

        await Assert.ThrowsExactlyAsync<UntrustedRecordException>(() => monitorManager.RunAsync(CancellationToken.None));

        Assert.HasCount(1, blobService.Contents);
        Assert.IsTrue(_logger.Messages.Any(message => message.StartsWith(MonitorManager.StorageAccessMessage)));
    }

    [TestMethod]
    [DataRow("+unknown", "fine")]
    [DataRow("+unknown", "  ")]
    public async Task ApproveChangeRefusesBadRequestsTest(string changeKey, string reason)
    {
        await _monitorManager.RunAsync(CancellationToken.None);

        await Assert.ThrowsExactlyAsync<MonitorRequestException>(() =>
            _monitorManager.ApproveChangeAsync(new ApprovalRequest(changeKey, reason), "ada", CancellationToken.None)
        );
        await Assert.ThrowsExactlyAsync<MonitorRequestException>(() =>
            _monitorManager.ApproveChangeAsync(null, "ada", CancellationToken.None)
        );
    }

    [TestMethod]
    public async Task ApproveBaselineRefusesAnOldPageTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        DateTimeOffset seenScan = _clock.GetUtcNow();
        await RunNextHourAsync();

        await Assert.ThrowsExactlyAsync<MonitorRequestException>(() =>
            _monitorManager.ApproveBaselineAsync(new BaselineApprovalRequest(seenScan), "ada", CancellationToken.None)
        );
    }

    [TestMethod]
    public async Task AddTrustedCAOnlyTakesCACertificatesTest()
    {
        SampleCertificates certificates = new(_clock.GetUtcNow());
        string trustedCA = Convert.ToBase64String(certificates.TrustedCA);

        await _monitorManager.AddTrustedCAAsync(new TrustedCARequest(trustedCA), CancellationToken.None);

        CollectionAssert.AreEqual(
            new List<string> { trustedCA },
            await _monitorManager.ReadTrustedCAsAsync(CancellationToken.None)
        );
        foreach (string? refused in new List<string?> { null, "", "%%%", certificates.MakeSelfSigned("app") })
        {
            await Assert.ThrowsExactlyAsync<MonitorRequestException>(() =>
                _monitorManager.AddTrustedCAAsync(new TrustedCARequest(refused!), CancellationToken.None)
            );
        }
    }

    [TestMethod]
    public async Task GetFilesReturnNothingBeforeTheFirstScanTest()
    {
        Assert.IsNull(await _monitorManager.GetLatestScanFileAsync(CancellationToken.None));
        Assert.IsNull(await _monitorManager.GetBaselineFileAsync(CancellationToken.None));
        Assert.IsNull((await _monitorManager.GetStatusAsync("ada", true, CancellationToken.None)).LastScan);
    }

    [TestMethod]
    [DataRow("Approver", true, true)]
    [DataRow("Reader", true, false)]
    [DataRow("Other", false, false)]
    public void FromHeaderReadsRolesTest(string role, bool canRead, bool canApprove)
    {
        string header = MakeHeader($$$"""{"claims":[{"typ":"preferred_username","val":"ada@tiny.example"},{"typ":"roles","val":"{{{role}}}"}]}""");

        SignedInUser user = SignedInUser.FromHeader(header, isSignInEnforced: true)!;

        Assert.AreEqual("ada@tiny.example", user.Name);
        Assert.AreEqual(canRead, user.CanRead);
        Assert.AreEqual(canApprove, user.CanApprove);
    }

    [TestMethod]
    public void FromHeaderTrustsNothingWithoutEnforcedSignInTest()
    {
        string header = MakeHeader("""{"claims":[{"typ":"preferred_username","val":"eve"},{"typ":"roles","val":"Approver"}]}""");

        Assert.IsNull(SignedInUser.FromHeader(header, isSignInEnforced: false));
        Assert.IsNull(SignedInUser.FromHeader(null, isSignInEnforced: true));
        Assert.IsNull(SignedInUser.FromHeader("not base64!", isSignInEnforced: true));
        Assert.IsNull(SignedInUser.FromHeader(MakeHeader("{}"), isSignInEnforced: true));
    }

    private static string MakeHeader(string principalJson)
    {
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(principalJson));
    }
}
