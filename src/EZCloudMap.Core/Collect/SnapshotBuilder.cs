using System.Collections.Concurrent;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Collect;

public class SnapshotBuilder
{
    private readonly ConcurrentDictionary<string, CloudNode> _nodes = new();
    private readonly ConcurrentDictionary<string, CloudEdge> _edges = new();
    private readonly ConcurrentDictionary<string, ScanCoverage> _coverage = new();

    public string TenantID { get; set; } = "";
    public string TenantName { get; set; } = "";

    public void AddNode(CloudNode node)
    {
        _nodes[node.ID] = node;
    }

    public void AddNodeIfMissing(CloudNode node)
    {
        _nodes.TryAdd(node.ID, node);
    }

    public void AddEdge(CloudEdge edge)
    {
        _edges[edge.Key] = edge;
    }

    public void AddCoverage(ScanCoverage coverage)
    {
        _coverage[coverage.Area] = coverage;
    }

    public ScanCoverage? FindCoverage(string area)
    {
        return _coverage.GetValueOrDefault(area);
    }

    public CloudNode? FindNode(string nodeID)
    {
        return _nodes.GetValueOrDefault(nodeID);
    }

    public List<CloudNode> GetNodes(string nodeType)
    {
        return _nodes.Values.Where(node => node.Type == nodeType).ToList();
    }

    public List<CloudNode> GetResources(string resourceType)
    {
        return _nodes.Values.Where(node => node.IsResourceType(resourceType)).ToList();
    }

    public List<CloudEdge> GetEdges()
    {
        return _edges.Values.ToList();
    }

    public void RemoveNode(string nodeID)
    {
        _nodes.TryRemove(nodeID, out _);
    }

    public Snapshot Build(DateTimeOffset scannedAt)
    {
        return new Snapshot(
            scannedAt,
            TenantID,
            TenantName,
            _coverage.Values.OrderBy(coverage => coverage.Area, StringComparer.Ordinal).ToList(),
            _nodes.Values.OrderBy(node => node.ID, StringComparer.Ordinal).ToList(),
            _edges.Values.OrderBy(edge => edge.Key, StringComparer.Ordinal).ToList()
        );
    }
}
