using System.Text.Json.Serialization;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Monitor;

/// What the site needs to know about the monitor, next to the scans themselves.
public class MonitorOverview : MonitorStatus
{
    // The areas EZCloudMap still needs access to before it can store its first baseline. While this
    // has entries, nothing is compared and no change raises an alert.
    public List<string> WaitingForAccess { get; }

    // Changes in these areas raise no alert, because the newest scan or the baseline lacks them.
    public List<ScanCoverage> UnwatchedAreas { get; }

    // Null until the first scan.
    public StorageAccessReport? StorageAccess { get; }

    // Only for approvers, and only where the monitor has a site.
    public PortalAccessReport? PortalAccess { get; }

    // At most one for each change since the current baseline.
    public List<ChangeActor> ChangeActors { get; }

    public MonitorOverview(
        string userName,
        bool canApprove,
        DateTimeOffset? lastScan,
        BaselineRecord? baseline,
        List<string>? waitingForAccess,
        List<ScanCoverage>? unwatchedAreas,
        StorageAccessReport? storageAccess,
        PortalAccessReport? portalAccess,
        List<ChangeActor>? changeActors
    )
        : base(userName, canApprove, lastScan, baseline)
    {
        WaitingForAccess = waitingForAccess ?? [];
        UnwatchedAreas = unwatchedAreas ?? [];
        StorageAccess = storageAccess;
        PortalAccess = portalAccess;
        ChangeActors = changeActors ?? [];
    }
}

public class BaselineApprovalRequest : BaselineRequest
{
    // Has to be said out loud, because nothing in an unread area raises an alert afterwards.
    public bool AcceptIncompleteAreas { get; }

    public BaselineApprovalRequest(DateTimeOffset scannedAt, bool acceptIncompleteAreas = false)
        : base(scannedAt)
    {
        AcceptIncompleteAreas = acceptIncompleteAreas;
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true
)]
[JsonSerializable(typeof(MonitorOverview))]
[JsonSerializable(typeof(BaselineApprovalRequest))]
public partial class MonitorOverviewJsonContext : JsonSerializerContext { }
