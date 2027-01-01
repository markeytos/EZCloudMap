using System.Text.Json.Serialization;

namespace EZCloudMap.Core.Models;

public class Snapshot
{
    public const string CurrentSchema = "ezcloudmap/1.0";
    public const string SchemaFamily = "ezcloudmap/1.";

    public string Schema { get; }
    public DateTimeOffset ScannedAt { get; }
    public string TenantID { get; }
    public string TenantName { get; }
    public bool IsRedacted { get; }
    public List<ScanCoverage> Coverage { get; }
    public List<CloudNode> Nodes { get; }
    public List<CloudEdge> Edges { get; }

    // A comparison asks for the same thing once per link, and a large tenant has 100,000 of them.
    private readonly Lazy<HashSet<string>> _nodeIDs;

    // People, groups and apps from other tenants only get into a scan through the access found here.
    private static readonly List<string> AccessAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.DirectoryRoles,
        ScanAreas.EligibleDirectoryRoles, ScanAreas.Principals, ScanAreas.Apps,
    ];

    [JsonConstructor]
    public Snapshot(
        string schema,
        DateTimeOffset scannedAt,
        string tenantID,
        string tenantName,
        bool isRedacted,
        List<ScanCoverage> coverage,
        List<CloudNode> nodes,
        List<CloudEdge> edges
    )
    {
        Schema = schema;
        ScannedAt = scannedAt;
        TenantID = tenantID;
        TenantName = tenantName;
        IsRedacted = isRedacted;
        Coverage = coverage;
        Nodes = nodes;
        Edges = edges;
        _nodeIDs = new Lazy<HashSet<string>>(() => nodes.Select(node => node.ID).ToHashSet());
    }

    public Snapshot(
        DateTimeOffset scannedAt,
        string tenantID,
        string tenantName,
        List<ScanCoverage> coverage,
        List<CloudNode> nodes,
        List<CloudEdge> edges
    )
        : this(CurrentSchema, scannedAt, tenantID, tenantName, false, coverage, nodes, edges) { }

    public bool HasNode(string nodeID)
    {
        return _nodeIDs.Value.Contains(nodeID);
    }

    /// Whether access that the other scan could read went unread here, along with whoever holds it.
    public bool HasNewAccessGap(Snapshot otherScan)
    {
        List<ScanCoverage> otherGaps = otherScan
            .Coverage.Where(coverage => coverage.State != ScanCoverage.Complete)
            .ToList();
        return Coverage.Any(coverage =>
            coverage.State != ScanCoverage.Complete
            && AccessAreas.Contains(coverage.Area)
            // A resource whose own read failed only misses its firewall or federated credentials.
            && !(coverage.Area == ScanAreas.Resources && coverage.HasOnlyItemGaps())
            && coverage.IsNewGap(otherGaps)
        );
    }

    public bool IsAreaComplete(string area)
    {
        return Coverage.Any(coverage =>
            coverage.Area == area && coverage.State == ScanCoverage.Complete
        );
    }
}
