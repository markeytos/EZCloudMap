using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis.Checks;

public static class AccessChecks
{
    public static List<Finding> Run(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (CloudEdge edge in graph.Snapshot.Edges.Where(edge => edge.Kind == EdgeKinds.Role))
        {
            CloudNode? principal = graph.Find(edge.From);
            CloudNode? scope = graph.Find(edge.To);
            CloudNode? role = graph.GetRole(edge);
            if (principal == null || scope == null)
            {
                continue;
            }
            string edgeID = $"{edge.From}>{edge.To}>{edge.Label}";
            if (principal.GetSetting(SettingNames.State) == EntraCollector.DeletedState)
            {
                findings.Add(
                    new Finding(
                        "role-deleted-identity",
                        FindingAreas.Access,
                        Severity.Low,
                        $"{edge.Label} on {scope.Name} belongs to a deleted identity",
                        "The assignment does nothing now, but it hides the ones that matter.",
                        "Remove the role assignment.",
                        edgeID,
                        [edge.From, edge.To]
                    )
                );
                continue;
            }
            bool isWide = scope.Type is NodeTypes.RootScope or NodeTypes.ManagementGroup or NodeTypes.Subscription;
            bool canAssignRoles =
                role != null
                && RolePower.AllowsAction(role, RolePower.AssignRoles)
                && role.GetSetting(SettingNames.Condition) == null
                && !AccessGrant.HasCondition(edge);
            if (!isWide || !canAssignRoles)
            {
                continue;
            }
            if (scope.Type == NodeTypes.RootScope)
            {
                findings.Add(
                    new Finding(
                        "role-root-scope",
                        FindingAreas.Access,
                        Severity.Critical,
                        $"{principal.Name} is {edge.Label} over every subscription",
                        "The role is assigned at the root scope, usually by using “elevate access”.",
                        "Remove the assignment as soon as the emergency is over.",
                        edgeID,
                        [edge.From, edge.To]
                    )
                );
                continue;
            }
            AddStandingAccessFinding(graph, findings, edge, principal, scope, edgeID);
        }
        findings.AddRange(FindRiskyCustomRoles(graph));
        findings.AddRange(FindGroupsWithWeakOwners(graph));
        return findings;
    }

    private static void AddStandingAccessFinding(
        TenantGraph graph,
        List<Finding> findings,
        CloudEdge edge,
        CloudNode principal,
        CloudNode scope,
        string edgeID
    )
    {
        bool isGuest = principal.GetSetting(SettingNames.UserType) == "Guest";
        if (isGuest)
        {
            findings.Add(
                new Finding(
                    "role-guest-admin",
                    FindingAreas.Access,
                    Severity.High,
                    $"A guest, {principal.Name}, is {edge.Label} of {scope.Name}",
                    "Another organization decides how this account is protected and when it is closed.",
                    "Give the role to an account in this tenant, or limit it to what the guest needs.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
        else if (principal.Type == NodeTypes.App)
        {
            findings.Add(
                new Finding(
                    "role-app-admin",
                    FindingAreas.Access,
                    Severity.High,
                    $"The app {principal.Name} is {edge.Label} of {scope.Name}",
                    "Anyone with one of the app’s credentials can give out roles here.",
                    "Use a role that can’t assign roles, on the resource group the app needs.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
        else if (principal.Type == NodeTypes.ManagedIdentity)
        {
            findings.Add(
                new Finding(
                    "role-identity-admin",
                    FindingAreas.Access,
                    Severity.High,
                    $"The managed identity {principal.Name} is {edge.Label} of {scope.Name}",
                    "Anyone who can run code on a resource that uses it can give out roles here.",
                    "Use a role that can’t assign roles, on the resource group the identity needs.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
        else if (principal.Type == NodeTypes.Group)
        {
            AddGroupFinding(graph, findings, edge, principal, scope, edgeID);
        }
        else if (principal.Type == NodeTypes.User && edge.State == CloudEdge.ActiveState)
        {
            findings.Add(
                new Finding(
                    "role-standing-admin",
                    FindingAreas.Access,
                    Severity.Medium,
                    $"{principal.Name} is always {edge.Label} of {scope.Name}",
                    "A stolen session has full control at any time of day.",
                    "Make the role eligible in Privileged Identity Management, so it is only active when needed.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
    }

    private static void AddGroupFinding(
        TenantGraph graph,
        List<Finding> findings,
        CloudEdge edge,
        CloudNode group,
        CloudNode scope,
        string edgeID
    )
    {
        List<CloudNode> members = graph.GetMembers(group.ID);
        List<string> guestNames = members
            .Where(member => member.GetSetting(SettingNames.UserType) == "Guest")
            .Select(member => member.Name)
            .ToList();
        if (guestNames.Count > 0)
        {
            findings.Add(
                new Finding(
                    "role-guest-admin",
                    FindingAreas.Access,
                    Severity.High,
                    $"Guests are {edge.Label} of {scope.Name} through {group.Name}",
                    $"{string.Join(", ", guestNames)}: another organization decides how these accounts are protected and when they are closed.",
                    "Take the guests out of the group, or give the group a role that can’t assign roles.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
        else if (members.Count > 0 && edge.State == CloudEdge.ActiveState)
        {
            findings.Add(
                new Finding(
                    "role-standing-admin",
                    FindingAreas.Access,
                    Severity.Medium,
                    $"Everyone in {group.Name} is always {edge.Label} of {scope.Name}",
                    $"That is {members.Count} {(members.Count == 1 ? "member" : "members")}. A stolen session of any of them has full control at any time of day.",
                    "Make the role eligible in Privileged Identity Management, so it is only active when needed.",
                    edgeID,
                        [edge.From, edge.To]
                )
            );
        }
    }

    private static List<Finding> FindRiskyCustomRoles(TenantGraph graph)
    {
        return graph
            .GetNodes(NodeTypes.RoleDefinition)
            .Where(role =>
                role.IsSettingTrue(SettingNames.CustomRole)
                && RolePower.AllowsAction(role, RolePower.AssignRoles)
            )
            .Select(role => new Finding(
                "role-custom-assigns",
                FindingAreas.Access,
                Severity.Medium,
                $"The custom role {role.Name} can give out roles",
                "Anyone holding it can make themselves Owner, which its name may not suggest.",
                "Remove roleAssignments/write and any wildcard that includes it.",
                role.ID
            ))
            .ToList();
    }

    private static List<Finding> FindGroupsWithWeakOwners(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (CloudNode group in graph.GetNodes(NodeTypes.Group))
        {
            bool holdsRole =
                graph.GetOutgoing(group.ID, EdgeKinds.Role).Count > 0
                || graph.GetOutgoing(group.ID, EdgeKinds.DirectoryRole).Count > 0;
            List<string> guestOwners = graph
                .GetIncoming(group.ID, EdgeKinds.Owner)
                .Select(edge => graph.Find(edge.From))
                .Where(owner => owner?.GetSetting(SettingNames.UserType) == "Guest")
                .Select(owner => owner!.Name)
                .ToList();
            if (holdsRole && guestOwners.Count > 0)
            {
                findings.Add(
                    new Finding(
                        "group-guest-owner",
                        FindingAreas.Access,
                        Severity.High,
                        $"A guest owns {group.Name}, which holds roles",
                        $"{string.Join(", ", guestOwners)} can add anyone to the group, and so to its roles.",
                        "Remove the guest as owner.",
                        group.ID
                    )
                );
            }
        }
        return findings;
    }
}
