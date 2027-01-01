using System.Net;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;
using EZCloudMap.Core.Services;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class AzureReaderTests
{
    [TestMethod]
    public async Task ListFollowsPagesTest()
    {
        ScriptedHandler handler = new(
            Reply(HttpStatusCode.OK, """{"value":[1],"nextLink":"https://management.azure.com/next"}"""),
            Reply(HttpStatusCode.OK, """{"value":[2]}""")
        );

        List<JsonElement> rows = await MakeReader(handler).ListResourceManagerAsync("/things", CancellationToken.None);

        Assert.HasCount(2, rows);
        Assert.IsTrue(handler.Requests.All(request => request == "GET"));
    }

    [TestMethod]
    [DataRow("https://evil.example/next")]
    [DataRow("http://management.azure.com/next")]
    public async Task ListNeverSendsTheTokenElsewhereTest(string nextLink)
    {
        ScriptedHandler handler = new(Reply(HttpStatusCode.OK, $$"""{"value":[],"nextLink":"{{nextLink}}"}"""));

        await Assert.ThrowsExactlyAsync<AzureReadException>(() =>
            MakeReader(handler).ListResourceManagerAsync("/things", CancellationToken.None)
        );
        Assert.HasCount(1, handler.Requests);
    }

    [TestMethod]
    public async Task ListRetriesWhenAzureIsBusyTest()
    {
        HttpResponseMessage busy = Reply(HttpStatusCode.TooManyRequests, "{}");
        busy.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
        ScriptedHandler handler = new(busy, Reply(HttpStatusCode.OK, """{"value":[1]}"""));

        List<JsonElement> rows = await MakeReader(handler).ListGraphAsync("/v1.0/things", CancellationToken.None);

        Assert.HasCount(1, rows);
    }

    [TestMethod]
    public async Task ListReportsDeniedAccessTest()
    {
        ScriptedHandler handler = new(
            Reply(HttpStatusCode.Forbidden, """{"error":{"code":"AuthorizationFailed"}}""")
        );

        AzureReadException denied = await Assert.ThrowsExactlyAsync<AzureReadException>(() =>
            MakeReader(handler).ListGraphAsync("/v1.0/things", CancellationToken.None)
        );

        Assert.IsTrue(denied.IsDenied);
        Assert.Contains("AuthorizationFailed", denied.Message);
    }

    [TestMethod]
    public async Task SearchResourceGraphFollowsPagesTest()
    {
        ScriptedHandler handler = new(
            Reply(HttpStatusCode.OK, """{"data":[{"id":"a"}],"$skipToken":"page2"}"""),
            Reply(HttpStatusCode.OK, """{"data":[{"id":"b"}]}""")
        );

        List<JsonElement> rows = await MakeReader(handler).SearchResourceGraphAsync("resources", CancellationToken.None);

        CollectionAssert.AreEqual(new List<string?> { "a", "b" }, rows.Select(row => row.GetText("id")).ToList());
        Assert.DoesNotContain("skipToken", handler.Bodies[0]);
        Assert.Contains("\"$skipToken\":\"page2\"", handler.Bodies[1]);
    }

    [TestMethod]
    public async Task GetDirectoryObjectsAsksForAThousandAtATimeTest()
    {
        ScriptedHandler handler = new(
            Reply(HttpStatusCode.OK, """{"value":[{"id":"first"}]}"""),
            Reply(HttpStatusCode.OK, """{"value":[{"id":"second"}]}""")
        );
        List<string> objectIDs = Enumerable.Range(1, 1001).Select(number => $"id{number}").ToList();

        List<JsonElement> directoryObjects = await MakeReader(handler)
            .GetDirectoryObjectsAsync([.. objectIDs, "id1"], CancellationToken.None);

        Assert.HasCount(2, directoryObjects);
        List<int> askedCounts = handler.Bodies
            .Select(body => JsonDocument.Parse(body).RootElement.GetItems("ids").Count)
            .ToList();
        CollectionAssert.AreEqual(new List<int> { 1000, 1 }, askedCounts);
    }

    [TestMethod]
    public async Task GetDirectoryObjectsAsksForEveryPropertyTheScanUsesTest()
    {
        ScriptedHandler handler = new(Reply(HttpStatusCode.OK, """{"value":[]}"""));

        await MakeReader(handler).GetDirectoryObjectsAsync(["id1"], CancellationToken.None);

        // Microsoft Graph leaves out what the address doesn't name, and the fake tenant doesn't.
        CollectionAssert.IsSubsetOf(
            new List<string>
            {
                "id", "displayName", "userPrincipalName", "userType", "accountEnabled",
                "servicePrincipalType", "appId", "isAssignableToRole", "visibility",
            },
            handler.Addresses.Single().Split('=').Last().Split(',').ToList()
        );
    }

    [TestMethod]
    public async Task ListRetriesAfterATimeoutTest()
    {
        ScriptedHandler handler = new(
            new TaskCanceledException("timed out"),
            new HttpRequestException("dropped"),
            Reply(HttpStatusCode.OK, """{"value":[1]}""")
        );
        FakeTimeProvider clock = new();

        List<JsonElement> rows = await RunWithoutWaitingAsync(
            clock,
            MakeReader(handler, clock).ListGraphAsync("/v1.0/things", CancellationToken.None)
        );

        Assert.HasCount(1, rows);
    }

    [TestMethod]
    [DataRow(true, HttpStatusCode.RequestTimeout)]
    [DataRow(false, HttpStatusCode.ServiceUnavailable)]
    public async Task ListReportsAReadThatNeverGetsAnAnswerTest(bool isTimeout, HttpStatusCode expected)
    {
        Exception failure = isTimeout ? new TaskCanceledException() : new HttpRequestException();
        ScriptedHandler handler = new(Enumerable.Repeat<object>(failure, 6).ToArray());
        FakeTimeProvider clock = new();

        AzureReadException unanswered = await Assert.ThrowsExactlyAsync<AzureReadException>(() =>
            RunWithoutWaitingAsync(clock, MakeReader(handler, clock).ListGraphAsync("/v1.0/things", CancellationToken.None))
        );

        Assert.AreEqual(expected, unanswered.StatusCode);
        Assert.HasCount(6, handler.Requests);
    }

    [TestMethod]
    public async Task ListStopsWhenTheCallerCancelsTest()
    {
        using CancellationTokenSource cancellation = new();
        ScriptedHandler handler = new(new TaskCanceledException());
        handler.BeforeReply = cancellation.Cancel;

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            MakeReader(handler).ListGraphAsync("/v1.0/things", cancellation.Token)
        );
        Assert.HasCount(1, handler.Requests);
    }

    [TestMethod]
    [DataRow(null, "management.azure.com")]
    [DataRow("USGov", "management.usgovcloudapi.net")]
    public void FromNamePicksTheCloudTest(string? cloudName, string expectedHost)
    {
        Assert.AreEqual(expectedHost, CloudEndpoints.FromName(cloudName).ResourceManager.Host);
    }

    [TestMethod]
    public void FromNameRefusesUnknownCloudsTest()
    {
        Assert.ThrowsExactly<ArgumentException>(() => CloudEndpoints.FromName("moon"));
    }

    [TestMethod]
    [DataRow("<html>Sign in to the proxy</html>")]
    [DataRow("{}")]
    [DataRow("""{"value":null,"data":"none"}""")]
    public async Task AnAnswerThatCannotBeReadIsAFailedReadTest(string answer)
    {
        List<Func<AzureReader, Task<List<JsonElement>>>> reads =
        [
            reader => reader.ListGraphAsync("/v1.0/things", CancellationToken.None),
            reader => reader.SearchResourceGraphAsync("resources", CancellationToken.None),
            reader => reader.GetDirectoryObjectsAsync(["id1"], CancellationToken.None),
            reader => reader.QueryLogsAsync("workspace", "Usage", CancellationToken.None),
        ];
        foreach (Func<AzureReader, Task<List<JsonElement>>> read in reads)
        {
            AzureReadException unread = await Assert.ThrowsExactlyAsync<AzureReadException>(() =>
                read(MakeReader(new ScriptedHandler(Reply(HttpStatusCode.OK, answer))))
            );

            Assert.Contains("could not be read", unread.Message);
        }
    }

    [TestMethod]
    public async Task ARefusedTokenForOneServiceIsOnlyAFailedReadTest()
    {
        AzureReader reader = MakeReader(
            new ScriptedHandler(Reply(HttpStatusCode.OK, """{"value":[1]}""")),
            credential: new FakeCredential("loganalytics")
        );

        AzureReadException refused = await Assert.ThrowsExactlyAsync<AzureReadException>(() =>
            reader.QueryLogsAsync("workspace", "Usage", CancellationToken.None)
        );

        Assert.IsTrue(refused.IsDenied);
        Assert.EndsWith("gave no access token (AADSTS50076)", refused.Message);
        Assert.HasCount(1, await reader.ListGraphAsync("/v1.0/things", CancellationToken.None));
    }

    [TestMethod]
    public async Task WithoutAnySignInTheReadStopsTest()
    {
        AzureReader reader = MakeReader(new ScriptedHandler(), credential: new FakeCredential("https"));

        await Assert.ThrowsExactlyAsync<AuthenticationFailedException>(() =>
            reader.ListGraphAsync("/v1.0/things", CancellationToken.None)
        );
    }

    private static AzureReader MakeReader(
        ScriptedHandler handler,
        TimeProvider? clock = null,
        TokenCredential? credential = null
    )
    {
        return new AzureReader(
            new HttpClient(handler),
            credential ?? new FakeCredential(),
            CloudEndpoints.FromName("public"),
            clock ?? TimeProvider.System
        );
    }

    private static async Task<List<JsonElement>> RunWithoutWaitingAsync(
        FakeTimeProvider clock,
        Task<List<JsonElement>> read
    )
    {
        while (!read.IsCompleted)
        {
            clock.Advance(TimeSpan.FromMinutes(1));
            await Task.Yield();
        }
        return await read;
    }

    private static HttpResponseMessage Reply(HttpStatusCode statusCode, string content)
    {
        return new HttpResponseMessage(statusCode) { Content = new StringContent(content) };
    }

    private class ScriptedHandler : HttpMessageHandler
    {
        private readonly Queue<object> _replies;

        public List<string> Requests { get; } = [];
        public List<string> Bodies { get; } = [];
        public List<string> Addresses { get; } = [];
        public Action BeforeReply { get; set; } = () => { };

        /// Each reply is an HttpResponseMessage to return or an Exception to throw.
        public ScriptedHandler(params object[] replies)
        {
            _replies = new Queue<object>(replies);
        }

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request.Method.Method);
            Addresses.Add(request.RequestUri!.ToString());
            Bodies.Add(request.Content == null ? "" : await request.Content.ReadAsStringAsync(cancellationToken));
            BeforeReply();
            object reply = _replies.Dequeue();
            return reply is Exception failure ? throw failure : (HttpResponseMessage)reply;
        }
    }

    private class FakeCredential : TokenCredential
    {
        private readonly string? _refusedService;

        public FakeCredential(string? refusedService = null)
        {
            _refusedService = refusedService;
        }

        public override AccessToken GetToken(TokenRequestContext context, CancellationToken cancellationToken)
        {
            return _refusedService != null && context.Scopes[0].Contains(_refusedService)
                ? throw new AuthenticationFailedException("AADSTS50076: ada@tiny.example must use MFA")
                : new AccessToken("token", DateTimeOffset.MaxValue);
        }

        public override ValueTask<AccessToken> GetTokenAsync(
            TokenRequestContext context,
            CancellationToken cancellationToken
        )
        {
            return ValueTask.FromResult(GetToken(context, cancellationToken));
        }
    }
}
