using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Azure.Core;
using Azure.Identity;

namespace EZCloudMap.Core.Services;

public partial class AzureReader : IAzureReader
{
    private const int MaxAttempts = 6;
    private const int DirectoryObjectsPerCall = 1000;
    private const int ConcurrentCalls = 8;
    private static readonly TimeSpan LongestWait = TimeSpan.FromSeconds(60);

    private readonly HttpClient _httpClient;
    private readonly TokenCredential _credential;
    private readonly CloudEndpoints _endpoints;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _callLimit = new(ConcurrentCalls);
    private readonly Lock _signInLock = new();
    private Task<bool> _signInCheck = Task.FromResult(false);

    public AzureReader(HttpClient httpClient, TokenCredential credential, CloudEndpoints endpoints)
        : this(httpClient, credential, endpoints, TimeProvider.System) { }

    public AzureReader(
        HttpClient httpClient,
        TokenCredential credential,
        CloudEndpoints endpoints,
        TimeProvider clock
    )
    {
        _clock = clock;
        _httpClient = httpClient;
        _credential = credential;
        _endpoints = endpoints;
    }

    public async Task<List<JsonElement>> SearchResourceGraphAsync(
        string query,
        CancellationToken cancellationToken
    )
    {
        Uri queryUrl = new(
            _endpoints.ResourceManager,
            "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01"
        );
        List<JsonElement> rows = [];
        string? skipToken = null;
        do
        {
            JsonObject options = new() { ["resultFormat"] = "objectArray", ["$top"] = 1000 };
            if (skipToken != null)
            {
                options["$skipToken"] = skipToken;
            }
            JsonObject body = new() { ["query"] = query, ["options"] = options };
            JsonElement page = await SendAsync(
                HttpMethod.Post,
                queryUrl,
                body.ToJsonString(),
                _endpoints.ResourceManager,
                cancellationToken
            );
            rows.AddRange(GetRequiredItems(page, "data", queryUrl));
            skipToken = page.GetText("$skipToken");
        } while (!string.IsNullOrEmpty(skipToken));
        return rows;
    }

    public Task<List<JsonElement>> ListResourceManagerAsync(
        string path,
        CancellationToken cancellationToken
    )
    {
        return ListAsync(_endpoints.ResourceManager, path, "nextLink", cancellationToken);
    }

    public Task<List<JsonElement>> ListGraphAsync(string path, CancellationToken cancellationToken)
    {
        return ListAsync(_endpoints.Graph, path, "@odata.nextLink", cancellationToken);
    }

    public async Task<List<JsonElement>> GetDirectoryObjectsAsync(
        List<string> objectIDs,
        CancellationToken cancellationToken
    )
    {
        Uri lookupUrl = new(
            _endpoints.Graph,
            "/v1.0/directoryObjects/getByIds?$select=id,displayName,userPrincipalName,userType,accountEnabled,servicePrincipalType,appId,isAssignableToRole,visibility"
        );
        List<JsonElement> directoryObjects = [];
        foreach (string[] objectIDPage in objectIDs.Distinct().Chunk(DirectoryObjectsPerCall))
        {
            JsonObject body = new()
            {
                ["ids"] = new JsonArray(
                    objectIDPage.Select(objectID => (JsonNode)JsonValue.Create(objectID)!).ToArray()
                ),
            };
            JsonElement page = await SendAsync(
                HttpMethod.Post,
                lookupUrl,
                body.ToJsonString(),
                _endpoints.Graph,
                cancellationToken
            );
            directoryObjects.AddRange(GetRequiredItems(page, "value", lookupUrl));
        }
        return directoryObjects;
    }

    public async Task<List<JsonElement>> QueryLogsAsync(
        string workspaceCustomerID,
        string query,
        CancellationToken cancellationToken
    )
    {
        Uri queryUrl = new(
            _endpoints.LogAnalytics,
            $"/v1/workspaces/{Uri.EscapeDataString(workspaceCustomerID)}/query"
        );
        JsonObject body = new() { ["query"] = query };
        JsonElement answer = await SendAsync(
            HttpMethod.Post,
            queryUrl,
            body.ToJsonString(),
            _endpoints.LogAnalytics,
            cancellationToken
        );
        return GetRequiredItems(answer, "tables", queryUrl).SelectMany(table => table.GetItems("rows")).ToList();
    }

    private async Task<List<JsonElement>> ListAsync(
        Uri service,
        string path,
        string nextLinkName,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> rows = [];
        Uri? pageUrl = new(service, path);
        while (pageUrl != null)
        {
            JsonElement page = await SendAsync(
                HttpMethod.Get,
                pageUrl,
                null,
                service,
                cancellationToken
            );
            rows.AddRange(GetRequiredItems(page, "value", pageUrl));
            string? nextLink = page.GetText(nextLinkName);
            pageUrl = string.IsNullOrEmpty(nextLink) ? null : new Uri(nextLink);
            // The access token goes with every call, so never follow a link to another host.
            if (pageUrl != null && (pageUrl.Host != service.Host || pageUrl.Scheme != "https"))
            {
                throw new AzureReadException(
                    HttpStatusCode.BadGateway,
                    $"{service.Host} returned a link to another host"
                );
            }
        }
        return rows;
    }

    /// An answer without its list is not an empty list: something there could not be read.
    private static List<JsonElement> GetRequiredItems(JsonElement answer, string listName, Uri url)
    {
        if (answer.Find(listName)?.ValueKind != JsonValueKind.Array)
        {
            throw MakeUnreadable(url);
        }
        return answer.GetItems(listName);
    }

    private static AzureReadException MakeUnreadable(Uri url)
    {
        return new AzureReadException(
            HttpStatusCode.BadGateway,
            $"{url.Host}{url.AbsolutePath} gave an answer that could not be read"
        );
    }

    private async Task<AccessToken> GetTokenAsync(Uri service, CancellationToken cancellationToken)
    {
        try
        {
            return await RequestTokenAsync(service, cancellationToken);
        }
        catch (AuthenticationFailedException ex)
        {
            // Someone who isn't signed in at all should hear that, and not get an empty snapshot.
            if (!await IsSignedInAsync())
            {
                throw;
            }
            Match errorCode = SignInErrorCode().Match(ex.Message);
            throw new AzureReadException(
                HttpStatusCode.Unauthorized,
                $"{service.Host} gave no access token{(errorCode.Success ? $" ({errorCode.Value})" : "")}"
            );
        }
    }

    /// Reads run side by side, and asking is slow, so those that fail together share one answer.
    private Task<bool> IsSignedInAsync()
    {
        lock (_signInLock)
        {
            if (_signInCheck.IsCompleted)
            {
                _signInCheck = HasTokenForAnyServiceAsync();
            }
            return _signInCheck;
        }
    }

    private async Task<bool> HasTokenForAnyServiceAsync()
    {
        List<Uri> services = [_endpoints.ResourceManager, _endpoints.Graph, _endpoints.LogAnalytics];
        foreach (Uri service in services)
        {
            try
            {
                await RequestTokenAsync(service, CancellationToken.None);
                return true;
            }
            catch (AuthenticationFailedException)
            {
                // Another service may still accept this account.
            }
        }
        return false;
    }

    private ValueTask<AccessToken> RequestTokenAsync(Uri service, CancellationToken cancellationToken)
    {
        return _credential.GetTokenAsync(
            new TokenRequestContext([new Uri(service, "/.default").ToString()]),
            cancellationToken
        );
    }

    private async Task<JsonElement> SendAsync(
        HttpMethod method,
        Uri url,
        string? body,
        Uri service,
        CancellationToken cancellationToken
    )
    {
        await _callLimit.WaitAsync(cancellationToken);
        try
        {
            for (int attempt = 1; ; attempt++)
            {
                AccessToken token = await GetTokenAsync(service, cancellationToken);
                using HttpRequestMessage request = new(method, url);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token.Token);
                if (body != null)
                {
                    request.Content = new StringContent(body, Encoding.UTF8, "application/json");
                }
                using HttpResponseMessage? reply = await TrySendAsync(
                    request,
                    isLastAttempt: attempt == MaxAttempts,
                    cancellationToken
                );
                if (reply == null)
                {
                    await Task.Delay(
                        TimeSpan.FromSeconds(Math.Pow(2, attempt)),
                        _clock,
                        cancellationToken
                    );
                    continue;
                }
                if (reply.IsSuccessStatusCode)
                {
                    return await ReadAnswerAsync(reply, url, cancellationToken);
                }
                bool canRetry =
                    reply.StatusCode == HttpStatusCode.TooManyRequests
                    || (int)reply.StatusCode >= 500;
                if (!canRetry || attempt == MaxAttempts)
                {
                    throw new AzureReadException(
                        reply.StatusCode,
                        $"{url.Host}{url.AbsolutePath} answered {(int)reply.StatusCode}{await ReadErrorCodeAsync(reply, cancellationToken)}"
                    );
                }
                await Task.Delay(GetWait(reply, attempt), _clock, cancellationToken);
            }
        }
        finally
        {
            _callLimit.Release();
        }
    }

    private static async Task<JsonElement> ReadAnswerAsync(
        HttpResponseMessage reply,
        Uri url,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using Stream content = await reply.Content.ReadAsStreamAsync(cancellationToken);
            using JsonDocument document = await JsonDocument.ParseAsync(
                content,
                cancellationToken: cancellationToken
            );
            return document.RootElement.Clone();
        }
        // A proxy can answer with a web page of its own.
        catch (JsonException)
        {
            throw MakeUnreadable(url);
        }
    }

    private async Task<HttpResponseMessage?> TrySendAsync(
        HttpRequestMessage request,
        bool isLastAttempt,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await _httpClient.SendAsync(request, cancellationToken);
        }
        // HttpClient reports its own timeout as a cancellation that nobody asked for.
        catch (Exception ex)
            when (ex is HttpRequestException
                || (ex is OperationCanceledException && !cancellationToken.IsCancellationRequested)
            )
        {
            if (!isLastAttempt)
            {
                return null;
            }
            bool hasTimedOut = ex is OperationCanceledException;
            string address = request.RequestUri!.Host + request.RequestUri.AbsolutePath;
            throw new AzureReadException(
                hasTimedOut ? HttpStatusCode.RequestTimeout : HttpStatusCode.ServiceUnavailable,
                $"{address} {(hasTimedOut ? "did not answer in time" : "could not be reached")}"
            );
        }
    }

    private static TimeSpan GetWait(HttpResponseMessage reply, int attempt)
    {
        TimeSpan wait = reply.Headers.RetryAfter?.Delta ?? TimeSpan.FromSeconds(Math.Pow(2, attempt));
        return wait < LongestWait ? wait : LongestWait;
    }

    private static async Task<string> ReadErrorCodeAsync(
        HttpResponseMessage reply,
        CancellationToken cancellationToken
    )
    {
        try
        {
            string content = await reply.Content.ReadAsStringAsync(cancellationToken);
            using JsonDocument document = JsonDocument.Parse(content);
            string? errorCode = document.RootElement.GetText("error.code");
            return errorCode == null ? "" : $" ({errorCode})";
        }
        catch (JsonException)
        {
            return "";
        }
    }

    [GeneratedRegex("AADSTS[0-9]+")]
    private static partial Regex SignInErrorCode();
}
