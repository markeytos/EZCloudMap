using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Viewer.Services;

/// Talks to the monitor when this site is served by one. The public viewer never calls it.
public interface IMonitorService
{
    bool IsConnected { get; }
    MonitorOverview? Status { get; }
    List<ChangeApproval> Approvals { get; }
    Task LoadAsync(TenantState tenantState);
    Task<string?> ApproveAsync(string changeKey, string reason);
    Task<string?> ApproveBaselineAsync(DateTimeOffset scannedAt, bool acceptIncompleteAreas);
    Task<string?> AddTrustedCAAsync(byte[] certificate);
    Task<string?> StartScanAsync();
}

public class MonitorService : IMonitorService
{
    private readonly HttpClient _httpClient;

    public bool IsConnected { get; }
    public MonitorOverview? Status { get; private set; }
    public List<ChangeApproval> Approvals { get; private set; } = [];

    public MonitorService(HttpClient httpClient, IConfiguration configuration)
    {
        _httpClient = httpClient;
        IsConnected = configuration["ConnectedToMonitor"] is "true" or "True";
    }

    public Task LoadAsync(TenantState tenantState)
    {
        return ExplainBadAnswersAsync(async () =>
        {
            await LoadAllAsync(tenantState);
            return true;
        });
    }

    private async Task LoadAllAsync(TenantState tenantState)
    {
        Status = await _httpClient.GetFromJsonAsync(
            "api/status",
            MonitorOverviewJsonContext.Default.MonitorOverview
        );
        Snapshot? current = await ReadSnapshotAsync("api/snapshots/latest");
        if (current == null)
        {
            return;
        }
        Snapshot? baseline = await ReadSnapshotAsync("api/snapshots/baseline");
        Approvals =
            await _httpClient.GetFromJsonAsync(
                "api/approvals",
                MonitorJsonContext.Default.ListChangeApproval
            ) ?? [];
        List<string> trustedCAs =
            await _httpClient.GetFromJsonAsync(
                "api/trusted-cas",
                MonitorJsonContext.Default.ListString
            ) ?? [];
        tenantState.Open(current, baseline, trustedCAs.Select(Convert.FromBase64String).ToList());
    }

    public Task<string?> ApproveAsync(string changeKey, string reason)
    {
        return ExplainBadAnswersAsync(() => SendApprovalAsync(changeKey, reason));
    }

    /// When a session ends, a sign-in page can arrive where data was expected.
    private static async Task<T> ExplainBadAnswersAsync<T>(Func<Task<T>> askMonitor)
    {
        try
        {
            return await askMonitor();
        }
        catch (JsonException ex)
        {
            throw new HttpRequestException(
                "Your session may have ended, so reload the page and try again.",
                ex
            );
        }
    }

    private async Task<string?> SendApprovalAsync(string changeKey, string reason)
    {
        using HttpResponseMessage reply = await _httpClient.PostAsJsonAsync(
            "api/approvals",
            new ApprovalRequest(changeKey, reason),
            MonitorJsonContext.Default.ApprovalRequest
        );
        if (!reply.IsSuccessStatusCode)
        {
            return await ReadProblemAsync(reply);
        }
        ChangeApproval approval = (
            await reply.Content.ReadFromJsonAsync(MonitorJsonContext.Default.ChangeApproval)
        )!;
        Approvals.Add(approval);
        return null;
    }

    public async Task<string?> StartScanAsync()
    {
        return await SendAsync("api/scan", new List<string>(), MonitorJsonContext.Default.ListString);
    }

    public Task<string?> ApproveBaselineAsync(DateTimeOffset scannedAt, bool acceptIncompleteAreas)
    {
        return SendAsync(
            "api/baseline",
            new BaselineApprovalRequest(scannedAt, acceptIncompleteAreas),
            MonitorOverviewJsonContext.Default.BaselineApprovalRequest
        );
    }

    public Task<string?> AddTrustedCAAsync(byte[] certificate)
    {
        return SendAsync(
            "api/trusted-cas",
            new TrustedCARequest(Convert.ToBase64String(certificate)),
            MonitorJsonContext.Default.TrustedCARequest
        );
    }

    private async Task<string?> SendAsync<T>(string path, T body, JsonTypeInfo<T> bodyType)
    {
        using HttpResponseMessage reply = await _httpClient.PostAsJsonAsync(path, body, bodyType);
        return reply.IsSuccessStatusCode ? null : await ReadProblemAsync(reply);
    }

    private async Task<Snapshot?> ReadSnapshotAsync(string path)
    {
        using HttpResponseMessage reply = await _httpClient.GetAsync(path);
        if (reply.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }
        reply.EnsureSuccessStatusCode();
        using Stream snapshotStream = await reply.Content.ReadAsStreamAsync();
        return await SnapshotSerializer.DeserializeAsync(snapshotStream);
    }

    private static async Task<string> ReadProblemAsync(HttpResponseMessage reply)
    {
        string problem = await reply.Content.ReadAsStringAsync();
        return problem is { Length: > 0 and < 300 } ? problem : $"The monitor answered {(int)reply.StatusCode}.";
    }
}
