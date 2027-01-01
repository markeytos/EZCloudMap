using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// A snapshot indexed for fast lookups in both directions.
public class TenantGraph
{
    private readonly Dictionary<string, CloudNode> _nodes;
    private readonly ILookup<string, CloudEdge> _outgoing;
    private readonly ILookup<string, CloudEdge> _incoming;
    private readonly ILookup<string, CloudNode> _nodesByType;
    private readonly ILookup<string?, CloudNode> _children;
    private readonly Lazy<List<SharedCertificate>> _sharedCertificates;
    private readonly Lazy<Dictionary<string, SharedCertificate>> _sharedCertificatesByID;
    private readonly Lazy<ILookup<string, string>> _partsWithRoles;

    public Snapshot Snapshot { get; }

    public TenantGraph(Snapshot snapshot)
    {
        Snapshot = snapshot;
        _nodes = snapshot
            .Nodes.GroupBy(node => node.ID)
            .ToDictionary(sameID => sameID.Key, sameID => sameID.First());
        _outgoing = snapshot.Edges.ToLookup(edge => edge.From);
        _incoming = snapshot.Edges.ToLookup(edge => edge.To);
        _nodesByType = snapshot.Nodes.ToLookup(node => node.Type);
        _children = snapshot.Nodes.ToLookup(node => node.ParentID);
        _sharedCertificates = new Lazy<List<SharedCertificate>>(() => SharedCertificate.FindAll(this));
        _sharedCertificatesByID = new Lazy<Dictionary<string, SharedCertificate>>(IndexSharedCertificates);
        _partsWithRoles = new Lazy<ILookup<string, string>>(FindPartsWithRoles);
    }

    public List<SharedCertificate> SharedCertificates
    {
        get { return _sharedCertificates.Value; }
    }

    public SharedCertificate? FindSharedCertificate(string credentialOrCertificateID)
    {
        return _sharedCertificatesByID.Value.GetValueOrDefault(credentialOrCertificateID);
    }

    private Dictionary<string, SharedCertificate> IndexSharedCertificates()
    {
        Dictionary<string, SharedCertificate> certificatesByID = [];
        foreach (SharedCertificate certificate in SharedCertificates)
        {
            certificatesByID[certificate.ID] = certificate;
            foreach (CloudNode credential in certificate.Credentials)
            {
                certificatesByID[credential.ID] = certificate;
            }
        }
        return certificatesByID;
    }

    public CloudNode? Find(string? nodeID)
    {
        return nodeID == null ? null : _nodes.GetValueOrDefault(nodeID);
    }

    public string GetName(string? nodeID)
    {
        return Find(nodeID)?.Name ?? nodeID?.Split('/').Last() ?? "";
    }

    public List<CloudNode> GetNodes(string nodeType)
    {
        return _nodesByType[nodeType].ToList();
    }

    public List<CloudNode> GetResources(string resourceType)
    {
        return _nodesByType[NodeTypes.Resource]
            .Where(node => node.IsResourceType(resourceType))
            .ToList();
    }

    public List<CloudNode> GetChildren(string nodeID, string nodeType)
    {
        return _children[nodeID].Where(child => child.Type == nodeType).ToList();
    }

    public List<CloudEdge> GetOutgoing(string nodeID, string edgeKind)
    {
        return _outgoing[nodeID].Where(edge => edge.Kind == edgeKind).ToList();
    }

    public List<CloudEdge> GetIncoming(string nodeID, string edgeKind)
    {
        return _incoming[nodeID].Where(edge => edge.Kind == edgeKind).ToList();
    }

    /// The node itself and every scope above it, closest first.
    public List<string> GetScopeChain(string nodeID)
    {
        List<string> chain = [];
        string? currentID = nodeID;
        while (currentID != null && !chain.Contains(currentID))
        {
            chain.Add(currentID);
            currentID = Find(currentID)?.ParentID ?? CloudIDs.GetContainer(currentID);
        }
        if (!chain.Contains(CloudIDs.RootScope))
        {
            chain.Add(CloudIDs.RootScope);
        }
        return chain;
    }

    /// Places inside a resource, such as one container or one secret, that have roles of their own.
    public List<string> GetPartsWithRoles(string resourceID)
    {
        return _partsWithRoles.Value[resourceID].ToList();
    }

    /// The resource worth showing that this place is a part of, or null if it isn't inside one.
    public CloudNode? GetResourceAround(string partID)
    {
        return GetScopeChain(partID).Skip(1).Select(Find).FirstOrDefault(IsWorthShowing);
    }

    /// It holds data, or it runs as an identity that someone could use.
    public bool IsWorthShowing(CloudNode? node)
    {
        return node != null
            && node.Type == NodeTypes.Resource
            && (IsSensitive(node) || GetOutgoing(node.ID, EdgeKinds.RunsAs).Count > 0);
    }

    private ILookup<string, string> FindPartsWithRoles()
    {
        return Snapshot
            .Edges.Where(edge => edge.Kind == EdgeKinds.Role)
            .Select(edge => edge.To)
            .Distinct()
            .Where(scopeID => GetResourceAround(scopeID) != null)
            .ToLookup(scopeID => GetResourceAround(scopeID)!.ID);
    }

    /// The groups this principal is in, counting groups inside groups.
    public List<CloudNode> GetGroupsOf(string principalID)
    {
        HashSet<string> seen = [principalID];
        Queue<string> memberIDs = new([principalID]);
        List<CloudNode> groups = [];
        while (memberIDs.TryDequeue(out string? memberID))
        {
            foreach (CloudEdge edge in GetOutgoing(memberID, EdgeKinds.Member))
            {
                if (seen.Add(edge.To) && Find(edge.To) is { } group)
                {
                    groups.Add(group);
                    memberIDs.Enqueue(edge.To);
                }
            }
        }
        return groups;
    }

    /// Everyone in a group except the groups themselves, counting groups inside groups.
    public List<CloudNode> GetMembers(string groupID)
    {
        HashSet<string> seen = [groupID];
        Queue<string> groupIDs = new([groupID]);
        List<CloudNode> members = [];
        while (groupIDs.TryDequeue(out string? currentGroupID))
        {
            foreach (CloudEdge edge in GetIncoming(currentGroupID, EdgeKinds.Member))
            {
                if (!seen.Add(edge.From) || Find(edge.From) is not { } member)
                {
                    continue;
                }
                if (member.Type == NodeTypes.Group)
                {
                    groupIDs.Enqueue(member.ID);
                }
                else
                {
                    members.Add(member);
                }
            }
        }
        return members;
    }

    public bool IsWithin(string nodeID, string scopeID)
    {
        return GetScopeChain(nodeID).Contains(scopeID);
    }

    public CloudNode? GetRole(CloudEdge roleEdge)
    {
        return Find(roleEdge.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID));
    }

    public List<CloudNode> GetSensitiveResources()
    {
        return _nodesByType[NodeTypes.Resource].Where(IsSensitive).ToList();
    }

    public static bool IsSensitive(CloudNode node)
    {
        return node.Type == NodeTypes.Resource
            && ResourceTypes.Sensitive.Contains(node.GetSetting(SettingNames.ResourceType) ?? "");
    }

    public string GetSubscriptionName(string nodeID)
    {
        string? subscriptionID = CloudIDs.GetSubscriptionID(nodeID);
        return subscriptionID == null
            ? "Tenant"
            : GetName(CloudIDs.ForSubscription(subscriptionID));
    }
}
