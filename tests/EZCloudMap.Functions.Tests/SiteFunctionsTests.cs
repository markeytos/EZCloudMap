using System.Text;
using System.Text.Json;
using Azure;
using Azure.Storage.Queues;
using Azure.Storage.Queues.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Infrastructure;
using Microsoft.Extensions.Time.Testing;

[assembly: DoNotParallelize]

namespace EZCloudMap.Functions.Tests;

[TestClass]
public class SiteFunctionsTests
{
    private const string SignInSetting = "WEBSITE_AUTH_ENABLED";

    private readonly CountingQueue _scanQueue = new();
    private readonly InMemoryMonitorStore _store = new();
    private readonly FakeAzureReader _reader = FakeTenant.Create();
    private readonly FakeTimeProvider _clock = new(new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero));
    private readonly MonitorManager _monitorManager;
    private readonly SiteFunctions _site;

    public SiteFunctionsTests()
    {
        _monitorManager = FakeMonitor.Create(_store, new FakeRunLock(), _reader, _clock, new ListLogger<MonitorManager>());
        _site = new SiteFunctions(_monitorManager, _scanQueue);
        Environment.SetEnvironmentVariable(SignInSetting, "True");
    }

    [TestCleanup]
    public void ForgetSignIn()
    {
        Environment.SetEnvironmentVariable(SignInSetting, null);
    }

    private static HttpRequest MakeRequest(string? role, string body = "{}", string contentType = "application/json")
    {
        DefaultHttpContext context = new();
        if (role != null)
        {
            string principal = $$$"""{"claims":[{"typ":"preferred_username","val":"ada"},{"typ":"roles","val":"{{{role}}}"}]}""";
            context.Request.Headers[SignedInUser.PrincipalHeader] = Convert.ToBase64String(Encoding.UTF8.GetBytes(principal));
        }
        byte[] content = Encoding.UTF8.GetBytes(body);
        context.Request.Body = new MemoryStream(content);
        context.Request.ContentLength = content.Length;
        context.Request.ContentType = contentType;
        return context.Request;
    }

    private List<Func<HttpRequest, Task<IActionResult>>> GetReads()
    {
        return
        [
            request => _site.GetStatusAsync(request, CancellationToken.None),
            request => _site.GetLatestAsync(request, CancellationToken.None),
            request => _site.GetBaselineAsync(request, CancellationToken.None),
            request => _site.GetApprovalsAsync(request, CancellationToken.None),
            request => _site.GetTrustedCAsAsync(request, CancellationToken.None),
        ];
    }

    private List<Func<HttpRequest, Task<IActionResult>>> GetWrites()
    {
        return
        [
            request => _site.ApproveChangeAsync(request, CancellationToken.None),
            request => _site.ApproveBaselineAsync(request, CancellationToken.None),
            request => _site.AddTrustedCAAsync(request, CancellationToken.None),
            request => _site.RequestScanAsync(request, CancellationToken.None),
        ];
    }

    private static int? GetStatusCode(IActionResult answer)
    {
        return answer is ContentResult { StatusCode: null } ? 200 : ((IStatusCodeActionResult)answer).StatusCode;
    }

    [TestMethod]
    [DataRow(null, 401)]
    [DataRow("Other", 403)]
    public async Task EveryEndpointRefusesPeopleWithoutARoleTest(string? role, int expectedStatusCode)
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        int recordCount = _store.Records.Count;
        foreach (Func<HttpRequest, Task<IActionResult>> endpoint in GetReads().Concat(GetWrites()))
        {
            Assert.AreEqual(expectedStatusCode, GetStatusCode(await endpoint(MakeRequest(role))));
        }
        Assert.HasCount(recordCount, _store.Records);
        Assert.AreEqual(0, _scanQueue.MessageCount);
    }

    [TestMethod]
    public async Task ReadersCanReadButNotWriteTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        int recordCount = _store.Records.Count;
        foreach (Func<HttpRequest, Task<IActionResult>> endpoint in GetReads())
        {
            IActionResult answer = await endpoint(MakeRequest(SignedInUser.ReaderRole));
            Assert.IsTrue(answer is FileContentResult || GetStatusCode(answer) == 200);
        }
        foreach (Func<HttpRequest, Task<IActionResult>> endpoint in GetWrites())
        {
            Assert.AreEqual(403, GetStatusCode(await endpoint(MakeRequest(SignedInUser.ReaderRole))));
        }
        Assert.HasCount(recordCount, _store.Records);
        Assert.AreEqual(0, _scanQueue.MessageCount);
    }

    [TestMethod]
    public async Task NobodyIsTrustedWhenSignInIsOffTest()
    {
        Environment.SetEnvironmentVariable(SignInSetting, null);
        foreach (Func<HttpRequest, Task<IActionResult>> endpoint in GetReads().Concat(GetWrites()))
        {
            Assert.AreEqual(401, GetStatusCode(await endpoint(MakeRequest(SignedInUser.ApproverRole))));
        }
    }

    [TestMethod]
    public async Task WritesOnlyTakeJsonTest()
    {
        foreach (Func<HttpRequest, Task<IActionResult>> endpoint in GetWrites())
        {
            HttpRequest request = MakeRequest(SignedInUser.ApproverRole, contentType: "text/plain");
            Assert.AreEqual(415, GetStatusCode(await endpoint(request)));
        }
    }

    [TestMethod]
    public async Task ApproversCanRequestAScanTest()
    {
        IActionResult answer = await _site.RequestScanAsync(MakeRequest(SignedInUser.ApproverRole), CancellationToken.None);

        Assert.AreEqual(202, GetStatusCode(answer));
        Assert.AreEqual(1, _scanQueue.MessageCount);
    }

    [TestMethod]
    public async Task ApproveBaselineReadsWhetherGapsAreAcceptedTest()
    {
        _reader.Fail("conditionalAccess/policies", System.Net.HttpStatusCode.Forbidden);
        await _monitorManager.RunAsync(CancellationToken.None);
        _clock.Advance(TimeSpan.FromMinutes(1));

        string withoutAnswer = """{"scannedAt":"2026-12-31T10:00:00+00:00"}""";
        string withAnswer = """{"scannedAt":"2026-12-31T10:00:00+00:00","acceptIncompleteAreas":true}""";

        Assert.AreEqual(400, GetStatusCode(await _site.ApproveBaselineAsync(MakeRequest(SignedInUser.ApproverRole, withoutAnswer), CancellationToken.None)));
        Assert.AreEqual(200, GetStatusCode(await _site.ApproveBaselineAsync(MakeRequest(SignedInUser.ApproverRole, withAnswer), CancellationToken.None)));
    }

    [TestMethod]
    public async Task GetStatusSendsWhatTheSiteNeedsTest()
    {
        await _monitorManager.RunAsync(CancellationToken.None);
        _reader.Answer("/beta/groups/group2/members", "[]");
        _clock.Advance(TimeSpan.FromHours(1));
        await _monitorManager.RunAsync(CancellationToken.None);

        ContentResult answer = (ContentResult)await _site.GetStatusAsync(MakeRequest(SignedInUser.ReaderRole), CancellationToken.None);

        using JsonDocument status = JsonDocument.Parse(answer.Content!);
        Assert.AreEqual(ActorStates.Unknown, status.RootElement.GetProperty("changeActors")[0].GetProperty("state").GetString());
        Assert.Contains("ezstore", status.RootElement.GetProperty("storageAccess").GetProperty("problem").GetString()!);
        Assert.AreEqual(JsonValueKind.Array, status.RootElement.GetProperty("unwatchedAreas").ValueKind);
        Assert.IsFalse(status.RootElement.GetProperty("canApprove").GetBoolean());
    }

    private class CountingQueue : QueueClient
    {
        public int MessageCount { get; private set; }

        public override Task<Response<SendReceipt>> SendMessageAsync(string messageText, CancellationToken cancellationToken)
        {
            MessageCount++;
            return Task.FromResult<Response<SendReceipt>>(null!);
        }
    }
}
