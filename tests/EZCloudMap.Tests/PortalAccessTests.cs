using System.Net;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class PortalAccessTests
{
    private const string AppQuery = "uniqueName eq 'ezcloudmap-app-sign-in'";
    private const string ServiceQuery = "appId eq 'signin1'";
    private const string Ada = """{"principalId":"ada","principalType":"User","principalDisplayName":"Ada","appRoleId":"role-approver"}""";
    private const string Team = """{"principalId":"team","principalType":"Group","principalDisplayName":"Team","appRoleId":"role-reader"}""";

    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero));
    private readonly ListLogger<MonitorManager> _logger = new();
    private readonly InMemoryMonitorStore _store = new();
    private readonly FakeAzureReader _reader = new();
    private readonly MonitorManager _monitorManager;

    public PortalAccessTests()
    {
        _reader.Answer(AppQuery, """[{"id":"object1","appId":"signin1"}]""");
        SetAssignmentRequired("true");
        SetAssignments(Ada);
        _reader.Answer("/beta/groups/team/members", "[]");
        _reader.Answer("getByIds", """
            [{"@odata.type":"#microsoft.graph.user","id":"ada","displayName":"Ada","userPrincipalName":"ada@tiny.example"},
             {"@odata.type":"#microsoft.graph.user","id":"eve","displayName":"Ada","userPrincipalName":"eve@tiny.example"}]
            """);
        _monitorManager = FakeMonitor.Create(_store, new FakeRunLock(), FakeTenant.Create(), _clock, _logger, _reader);
    }

    private void SetAssignmentRequired(string isRequired)
    {
        _reader.Answer(ServiceQuery, $$"""[{"id":"service1","appRoleAssignmentRequired":{{isRequired}},"appRoles":[{"id":"role-reader","value":"Reader"},{"id":"role-approver","value":"Approver"}]}]""");
    }

    private void SetAssignments(params string[] assignments)
    {
        _reader.Answer("/servicePrincipals/service1/appRoleAssignedTo", $"[{string.Join(',', assignments)}]");
    }

    private async Task<List<string>> RunAsync(string messageStart = MonitorManager.PortalAccessMessage)
    {
        _logger.Messages.Clear();
        _clock.Advance(TimeSpan.FromHours(1));
        await _monitorManager.RunAsync(CancellationToken.None);
        return _logger.Messages.Where(message => message.StartsWith(messageStart)).ToList();
    }

    private async Task<PortalAccessReport?> GetReportAsync(bool canApprove = true)
    {
        return (await _monitorManager.GetStatusAsync("ada", canApprove, CancellationToken.None)).PortalAccess;
    }

    [TestMethod]
    public async Task RunListsWhoIsThereAtTheFirstCheckTest()
    {
        Assert.EndsWith("make sure you know all of them: ada@tiny.example (Approver).", (await RunAsync()).Single());
        Assert.IsEmpty(await RunAsync());

        PortalUser user = (await GetReportAsync())!.Users.Single();
        Assert.AreEqual("ada@tiny.example", user.Name);
        Assert.AreEqual("Approver", user.Role);
        Assert.IsNull(await GetReportAsync(canApprove: false), "Readers must not see who has access.");
    }

    [TestMethod]
    public async Task RunReportsANewPersonOnceAndAgainAfterRemovalTest()
    {
        string eve = Ada.Replace("\"ada\"", "\"eve\"");
        await RunAsync();
        SetAssignments(Ada, eve);

        Assert.AreEqual("EZCloudMap portal access. High. eve@tiny.example can now open the site as Approver.", (await RunAsync()).Single());
        Assert.IsEmpty(await RunAsync());

        SetAssignments(Ada);
        Assert.IsEmpty(await RunAsync());
        SetAssignments(Ada, eve);
        Assert.HasCount(1, await RunAsync());
    }

    [TestMethod]
    public async Task RunReportsWhoJoinsAnAssignedGroupTest()
    {
        SetAssignments(Ada, Team);
        await RunAsync();
        _reader.Answer("/beta/groups/team/members", """
            [{"@odata.type":"#microsoft.graph.user","id":"eve","displayName":"Ada"},{"@odata.type":"#microsoft.graph.group","id":"nested","displayName":"Nested"}]
            """);

        string alert = (await RunAsync()).Single();

        Assert.Contains("eve@tiny.example can now open the site as Reader, through the group Team.", alert);
    }

    [TestMethod]
    public async Task RunReportsWhenEveryoneCanSignInTest()
    {
        await RunAsync();
        SetAssignmentRequired("false");

        Assert.Contains("Everyone in the tenant can now sign in", (await RunAsync()).Single());
        Assert.IsEmpty(await RunAsync());
        Assert.IsFalse((await GetReportAsync())!.IsAssignmentRequired);
    }

    [TestMethod]
    [DataRow("appRoleAssignedTo")]
    [DataRow("getByIds")]
    [DataRow(AppQuery)]
    public async Task RunKeepsWhatItKnewWhenTheCheckFailsTest(string failingPath)
    {
        await RunAsync();
        _reader.Fail(failingPath, HttpStatusCode.Forbidden);

        Assert.HasCount(1, await RunAsync(MonitorManager.LostViewMessage + " of who can open its site"));
        Assert.IsEmpty(await RunAsync(MonitorManager.LostViewMessage + " of who can open its site"));
        PortalAccessReport report = (await GetReportAsync())!;
        Assert.HasCount(1, report.Users);
        Assert.Contains("Application.Read.All", report.Problem!);

        _reader.StopFailing();
        Assert.IsEmpty(await RunAsync());
        Assert.IsNull((await GetReportAsync())!.Problem);
    }

    [TestMethod]
    public async Task RunSaysWhenTheSignInAppIsNotThereTest()
    {
        _reader.Answer(AppQuery, "[]");

        Assert.HasCount(1, await RunAsync(MonitorManager.LostViewMessage + " of who can open its site"));
        PortalAccessReport report = (await GetReportAsync())!;
        Assert.IsNull(report.CheckedOn);

        _reader.Answer(AppQuery, """[{"id":"object1","appId":"signin1"}]""");
        Assert.Contains("First check", (await RunAsync()).Single());
        Assert.HasCount(1, (await GetReportAsync())!.Users);
    }

    [TestMethod]
    public async Task RunSkipsTheCheckWithoutASiteTest()
    {
        MonitorManager managerWithoutSite = FakeMonitor.Create(_store, new FakeRunLock(), FakeTenant.Create(), _clock, _logger);

        await managerWithoutSite.RunAsync(CancellationToken.None);

        Assert.IsFalse(_logger.Messages.Any(message => message.Contains("open its site")));
        Assert.IsNull((await managerWithoutSite.GetStatusAsync("ada", true, CancellationToken.None)).PortalAccess);
    }
}
