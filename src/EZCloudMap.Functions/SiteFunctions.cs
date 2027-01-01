using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Azure.Storage.Queues;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Monitoring;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Azure.Functions.Worker;

namespace EZCloudMap.Functions;

public class SiteFunctions
{
    public const string HistoryContainer = "history";

    private const long LargestBody = 64 * 1024;
    private static readonly string SiteFolder = Path.Combine(AppContext.BaseDirectory, "wwwroot");

    private readonly MonitorManager _monitorManager;
    private readonly QueueClient _scanQueue;

    public SiteFunctions(MonitorManager monitorManager, QueueClient scanQueue)
    {
        _monitorManager = monitorManager;
        _scanQueue = scanQueue;
    }

    [Function("GetStatus")]
    public Task<IActionResult> GetStatusAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/status")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForReaderAsync(request, async user =>
            ToJson(
                await _monitorManager.GetStatusAsync(user.Name, user.CanApprove, cancellationToken),
                MonitorOverviewJsonContext.Default.MonitorOverview
            )
        );
    }

    [Function("GetLatest")]
    public Task<IActionResult> GetLatestAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/snapshots/latest")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForReaderAsync(request, async _ =>
            ToSnapshotFile(request, await _monitorManager.GetLatestScanFileAsync(cancellationToken))
        );
    }

    [Function("GetBaseline")]
    public Task<IActionResult> GetBaselineAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/snapshots/baseline")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForReaderAsync(request, async _ =>
            ToSnapshotFile(request, await _monitorManager.GetBaselineFileAsync(cancellationToken))
        );
    }

    [Function("GetApprovals")]
    public Task<IActionResult> GetApprovalsAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/approvals")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForReaderAsync(request, async _ =>
            ToJson(
                await _monitorManager.ReadApprovalsAsync(cancellationToken),
                MonitorJsonContext.Default.ListChangeApproval
            )
        );
    }

    [Function("GetTrustedCAs")]
    public Task<IActionResult> GetTrustedCAsAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "api/trusted-cas")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForReaderAsync(request, async _ =>
            ToJson(
                await _monitorManager.ReadTrustedCAsAsync(cancellationToken),
                MonitorJsonContext.Default.ListString
            )
        );
    }

    [Function("ApproveChange")]
    public Task<IActionResult> ApproveChangeAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/approvals")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForApproverAsync(request, async user =>
            ToJson(
                await _monitorManager.ApproveChangeAsync(
                    await ReadBodyAsync(request, MonitorJsonContext.Default.ApprovalRequest, cancellationToken),
                    user.Name,
                    cancellationToken
                ),
                MonitorJsonContext.Default.ChangeApproval
            )
        );
    }

    [Function("ApproveBaseline")]
    public Task<IActionResult> ApproveBaselineAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/baseline")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForApproverAsync(request, async user =>
            ToJson(
                await _monitorManager.ApproveBaselineAsync(
                    await ReadBodyAsync(
                        request,
                        MonitorOverviewJsonContext.Default.BaselineApprovalRequest,
                        cancellationToken
                    ),
                    user.Name,
                    cancellationToken
                ),
                MonitorJsonContext.Default.BaselineRecord
            )
        );
    }

    [Function("AddTrustedCA")]
    public Task<IActionResult> AddTrustedCAAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/trusted-cas")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForApproverAsync(request, async _ =>
        {
            await _monitorManager.AddTrustedCAAsync(
                await ReadBodyAsync(request, MonitorJsonContext.Default.TrustedCARequest, cancellationToken),
                cancellationToken
            );
            return new NoContentResult();
        });
    }

    [Function("RequestScan")]
    public Task<IActionResult> RequestScanAsync(
        [HttpTrigger(AuthorizationLevel.Anonymous, "post", Route = "api/scan")] HttpRequest request,
        CancellationToken cancellationToken
    )
    {
        return ForApproverAsync(request, async _ =>
        {
            await _scanQueue.SendMessageAsync("scan", cancellationToken);
            return new AcceptedResult();
        });
    }

    [Function("Site")]
    public IActionResult GetSiteFile(
        [HttpTrigger(AuthorizationLevel.Anonymous, "get", Route = "{*path}")] HttpRequest request,
        string? path
    )
    {
        request.HttpContext.Response.Headers["X-Content-Type-Options"] = "nosniff";
        request.HttpContext.Response.Headers["Referrer-Policy"] = "no-referrer";
        request.HttpContext.Response.Headers["Content-Security-Policy"] = "frame-ancestors 'none'";
        if (path == "appsettings.json")
        {
            return new ContentResult
            {
                Content = "{ \"ConnectedToMonitor\": true }",
                ContentType = "application/json",
            };
        }
        string filePath = Path.GetFullPath(Path.Combine(SiteFolder, path ?? ""));
        bool isInsideSite = filePath.StartsWith(
            SiteFolder + Path.DirectorySeparatorChar,
            StringComparison.Ordinal
        );
        if (isInsideSite && File.Exists(filePath))
        {
            bool isKnownType = new FileExtensionContentTypeProvider().TryGetContentType(
                filePath,
                out string? contentType
            );
            return new PhysicalFileResult(
                filePath,
                isKnownType ? contentType! : "application/octet-stream"
            );
        }
        // Addresses such as /changes are pages inside the app. A missing file is just missing.
        bool isPage = !Path.HasExtension(path) && path?.StartsWith("api/") != true;
        return isPage
            ? new PhysicalFileResult(Path.Combine(SiteFolder, "index.html"), "text/html")
            : new NotFoundResult();
    }

    private static Task<IActionResult> ForReaderAsync(
        HttpRequest request,
        Func<SignedInUser, Task<IActionResult>> answer
    )
    {
        return AnswerAsync(request, user => user.CanRead, answer);
    }

    private static async Task<IActionResult> ForApproverAsync(
        HttpRequest request,
        Func<SignedInUser, Task<IActionResult>> answer
    )
    {
        // Another site can send a form with this user's cookie, but it can't send JSON from one.
        if (request.ContentType?.StartsWith("application/json", StringComparison.OrdinalIgnoreCase) != true)
        {
            return new StatusCodeResult(StatusCodes.Status415UnsupportedMediaType);
        }
        return await AnswerAsync(request, user => user.CanApprove, answer);
    }

    private static async Task<IActionResult> AnswerAsync(
        HttpRequest request,
        Predicate<SignedInUser> isAllowed,
        Func<SignedInUser, Task<IActionResult>> answer
    )
    {
        bool isSignInEnforced = string.Equals(
            Environment.GetEnvironmentVariable("WEBSITE_AUTH_ENABLED"),
            "True",
            StringComparison.OrdinalIgnoreCase
        );
        SignedInUser? user = SignedInUser.FromHeader(
            request.Headers[SignedInUser.PrincipalHeader],
            isSignInEnforced
        );
        if (user == null)
        {
            return new UnauthorizedResult();
        }
        if (!isAllowed(user))
        {
            return ToProblem("Your account doesn’t have the role this needs.", StatusCodes.Status403Forbidden);
        }
        try
        {
            return await answer(user);
        }
        catch (MonitorRequestException ex)
        {
            return ToProblem(ex.Message, StatusCodes.Status400BadRequest);
        }
    }

    private static async Task<T?> ReadBodyAsync<T>(
        HttpRequest request,
        JsonTypeInfo<T> bodyType,
        CancellationToken cancellationToken
    )
    {
        if (request.ContentLength is null or > LargestBody)
        {
            throw new MonitorRequestException("The request is too large.");
        }
        try
        {
            return await JsonSerializer.DeserializeAsync(request.Body, bodyType, cancellationToken);
        }
        catch (JsonException)
        {
            throw new MonitorRequestException("The request is not valid JSON.");
        }
    }

    private static ContentResult ToProblem(string message, int statusCode)
    {
        return new ContentResult
        {
            Content = message,
            ContentType = "text/plain; charset=utf-8",
            StatusCode = statusCode,
        };
    }

    private static ContentResult ToJson<T>(T answer, JsonTypeInfo<T> answerType)
    {
        return new ContentResult
        {
            Content = JsonSerializer.Serialize(answer, answerType),
            ContentType = "application/json",
        };
    }

    private static IActionResult ToSnapshotFile(HttpRequest request, byte[]? compressedSnapshot)
    {
        if (compressedSnapshot == null)
        {
            return new NotFoundResult();
        }
        request.HttpContext.Response.Headers.ContentEncoding = "gzip";
        request.HttpContext.Response.Headers.CacheControl = "no-store";
        return new FileContentResult(compressedSnapshot, "application/json");
    }
}
