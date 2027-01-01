using System.Text.Json.Serialization;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;

namespace EZCloudMap.Monitoring;

/// What a scan left open. The next scan reads it to know what was reported already, which the scans
/// themselves can't tell when one of them missed an area.
public class ScanReport
{
    public DateTimeOffset ScannedAt { get; }

    // Null while there is no baseline yet, because access is missing.
    public DateTimeOffset? BaselineScannedAt { get; }
    public List<string> WaitingForAccess { get; }

    // Scans in a row that could read every area the monitor needs, but not all of it. Hours without
    // access don't count, or the first scan with access would no longer get a second look.
    public int ScansWaited { get; }
    public List<OpenChange> OpenChanges { get; }
    public List<ScanCoverage> UnwatchedAreas { get; }
    public StorageAccessReport StorageAccess { get; }
    public PortalAccessReport? PortalAccess { get; }

    public ScanReport(
        DateTimeOffset scannedAt,
        DateTimeOffset? baselineScannedAt,
        List<string> waitingForAccess,
        List<OpenChange> openChanges,
        List<ScanCoverage> unwatchedAreas,
        StorageAccessReport storageAccess,
        PortalAccessReport? portalAccess,
        int scansWaited = 0
    )
    {
        ScannedAt = scannedAt;
        BaselineScannedAt = baselineScannedAt;
        WaitingForAccess = waitingForAccess;
        OpenChanges = openChanges;
        UnwatchedAreas = unwatchedAreas;
        StorageAccess = storageAccess;
        PortalAccess = portalAccess;
        ScansWaited = scansWaited;
    }
}

public class OpenChange
{
    public string Key { get; }
    public string Title { get; }
    public ScanPlace Place { get; }

    // Starts again when a change goes away and comes back, so an older approval no longer counts.
    public DateTimeOffset FirstSeenOn { get; }
    public ChangeActor Actor { get; }

    public OpenChange(
        string key,
        string title,
        ScanPlace place,
        DateTimeOffset firstSeenOn,
        ChangeActor actor
    )
    {
        Key = key;
        Title = title;
        Place = place;
        FirstSeenOn = firstSeenOn;
        Actor = actor;
    }

    /// Whether this scan can tell that the change is gone, rather than just out of sight.
    public bool IsInSightOf(Snapshot current, Snapshot baseline)
    {
        bool mayBeLeftOut =
            Place.Area is (ScanAreas.Principals or ScanAreas.Apps)
            && Place.ItemID != null
            && !current.HasNode(Place.ItemID)
            && current.HasNewAccessGap(baseline);
        return !mayBeLeftOut && Place.WasReadBy(current);
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    UseStringEnumConverter = true
)]
[JsonSerializable(typeof(ScanReport))]
public partial class ScanReportJsonContext : JsonSerializerContext { }
