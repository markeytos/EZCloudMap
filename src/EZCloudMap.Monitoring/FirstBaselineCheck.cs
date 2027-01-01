using EZCloudMap.Core.Models;

namespace EZCloudMap.Monitoring;

/// Decides if a scan saw enough of the tenant to compare anything with. The first scan often runs
/// before someone grants access, and Azure then answers with empty lists instead of an error.
public static class FirstBaselineCheck
{
    private static readonly List<string> CoreAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.Apps, ScanAreas.Principals,
        ScanAreas.DirectoryRoles,
    ];

    // Every tenant with EZCloudMap in it has at least one of each.
    private static readonly List<string> NeverEmptyAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.DirectoryRoles,
    ];

    // In a large tenant, something else can fail in every scan. Watching most of it beats waiting.
    private const int LongestWaitForGaps = 5;

    /// A gap can also be a passing failure, so it only counts as normal when two scans in a row have it.
    public static List<string> FindMissingAccess(
        Snapshot scan,
        List<ScanCoverage> earlierGaps,
        int scansWaited
    )
    {
        List<string> newGaps = scan
            .Coverage.Where(coverage =>
                coverage.State != ScanCoverage.Complete && coverage.IsNewGap(earlierGaps)
            )
            .Select(coverage => coverage.Area)
            .ToList();
        bool waitsForGaps = scansWaited < LongestWaitForGaps;
        return CoreAreas
            .Where(area => !IsReadable(scan, area) || (waitsForGaps && newGaps.Contains(area)))
            .ToList();
    }

    public static bool IsEveryCoreAreaReadable(Snapshot scan)
    {
        return CoreAreas.All(area => IsReadable(scan, area));
    }

    public static List<string> FindEmptyAreas(Snapshot scan)
    {
        return NeverEmptyAreas.Where(area => !HasEntries(scan, area)).ToList();
    }

    private static bool IsReadable(Snapshot scan, string area)
    {
        if (scan.IsAreaComplete(area) && !NeverEmptyAreas.Contains(area))
        {
            return true;
        }
        // One item that can't be read must not keep the monitor waiting forever, so an area that was
        // partly read counts. But it has to hold something: a side question that worked isn't access.
        bool isPartlyRead = scan.Coverage.Any(coverage =>
            coverage.Area == area
            && coverage.State is (ScanCoverage.Complete or ScanCoverage.Partial)
        );
        return isPartlyRead && HasEntries(scan, area);
    }

    private static bool HasEntries(Snapshot scan, string area)
    {
        switch (area)
        {
            case ScanAreas.Resources:
                return scan.Nodes.Any(node => node.Type == NodeTypes.Subscription);
            case ScanAreas.AzureRoles:
                return scan.Edges.Any(edge => edge.Kind == EdgeKinds.Role);
            case ScanAreas.DirectoryRoles:
                return scan.Edges.Any(edge => edge.Kind == EdgeKinds.DirectoryRole);
            case ScanAreas.Apps:
                return scan.Nodes.Any(node => node.Type == NodeTypes.App);
            default:
                return scan.Nodes.Any(node => node.Type is NodeTypes.User or NodeTypes.Group);
        }
    }
}
