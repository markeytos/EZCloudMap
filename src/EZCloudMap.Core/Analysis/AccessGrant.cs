using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// A role assignment or access policy, and what it lets its holder do to one target.
public class AccessGrant
{
    public CloudEdge Edge { get; }
    public RolePower Power { get; }

    public AccessGrant(CloudEdge edge, RolePower power)
    {
        Edge = edge;
        Power = power;
    }

    /// Everything that gives access to the target: on itself, on a scope above it, or on a part of it.
    public static List<AccessGrant> ListFor(TenantGraph graph, CloudNode target)
    {
        List<AccessGrant> grants = [];
        foreach (string scopeID in graph.GetScopeChain(target.ID))
        {
            grants.AddRange(
                graph
                    .GetIncoming(scopeID, EdgeKinds.Role)
                    .Select(edge => new AccessGrant(
                        edge,
                        GetPower(graph, graph.GetRole(edge), target, HasCondition(edge))
                    ))
            );
        }
        foreach (string partID in graph.GetPartsWithRoles(target.ID))
        {
            grants.AddRange(
                graph
                    .GetIncoming(partID, EdgeKinds.Role)
                    .Select(edge => new AccessGrant(
                        edge,
                        RolePower.GetInside(graph.GetRole(edge), target, partID, HasCondition(edge))
                    ))
            );
        }
        grants.AddRange(
            graph
                .GetIncoming(target.ID, EdgeKinds.AccessPolicy)
                .Select(edge => new AccessGrant(
                    edge,
                    RolePower.ForAccessPolicy(edge.Settings.GetValueOrDefault(SettingNames.Permissions) ?? "")
                ))
        );
        return grants;
    }

    public static RolePower GetPower(TenantGraph graph, CloudNode? role, CloudNode target, bool hasCondition)
    {
        RolePower power = RolePower.Get(role, target, hasCondition);
        bool mayUseItsIdentity =
            power.Level == AccessLevel.Change
            && role != null
            && WayIn.IsUnknownType(target.GetSetting(SettingNames.ResourceType))
            && graph.GetOutgoing(target.ID, EdgeKinds.RunsAs).Count > 0;
        return mayUseItsIdentity ? new RolePower(AccessLevel.TakeOver, "may be able to act as it") : power;
    }

    public static bool HasCondition(CloudEdge roleEdge)
    {
        return roleEdge.Settings.ContainsKey(SettingNames.Condition);
    }
}
