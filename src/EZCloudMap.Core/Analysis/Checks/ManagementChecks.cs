using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis.Checks;

public static class ManagementChecks
{
    public static List<Finding> Run(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (CloudNode policy in graph.GetNodes(NodeTypes.PolicyAssignment))
        {
            if (policy.GetSetting(SettingNames.EnforcementMode) == "DoNotEnforce")
            {
                findings.Add(
                    Make("policy-not-enforced", Severity.Medium, policy.ID,
                        $"The policy “{policy.Name}” is not enforced",
                        $"On {graph.GetName(policy.ParentID)} it reports problems but blocks nothing.",
                        "Set its enforcement mode to enabled.")
                );
            }
        }
        foreach (CloudNode exemption in graph.GetNodes(NodeTypes.PolicyExemption))
        {
            if (exemption.GetDate(SettingNames.ExpiresOn) == null)
            {
                findings.Add(
                    Make("policy-exemption-forever", Severity.Medium, exemption.ID,
                        $"The exemption “{exemption.Name}” never ends",
                        $"{graph.GetName(exemption.ParentID)} is excused from a policy with no end date.",
                        "Set an end date, so someone has to look at it again.")
                );
            }
        }
        bool hasManagementGroups = graph.GetNodes(NodeTypes.ManagementGroup).Count > 1;
        foreach (CloudNode subscription in graph.GetNodes(NodeTypes.Subscription))
        {
            CloudNode? parent = graph.Find(subscription.ParentID);
            bool isAtTop = parent == null || parent.ParentID is null or CloudIDs.RootScope;
            if (hasManagementGroups && isAtTop)
            {
                findings.Add(
                    Make("subscription-ungrouped", Severity.Medium, subscription.ID,
                        $"{subscription.Name} sits outside your management groups",
                        "New subscriptions land at the top level, where the rules of your other groups don’t apply.",
                        "Move it into the right management group.")
                );
            }
        }
        findings.AddRange(FindUnlockedGroups(graph));
        return findings;
    }

    private static List<Finding> FindUnlockedGroups(TenantGraph graph)
    {
        List<string> lockedScopes = graph
            .GetNodes(NodeTypes.ResourceLock)
            .Select(resourceLock => resourceLock.ParentID!)
            .ToList();
        return graph
            .GetSensitiveResources()
            .Where(resource => !graph.GetScopeChain(resource.ID).Any(lockedScopes.Contains))
            .GroupBy(resource => resource.ParentID!)
            .Select(resourcesInGroup => Make(
                "group-no-lock",
                Severity.Low,
                resourcesInGroup.Key,
                $"{graph.GetName(resourcesInGroup.Key)} has no delete lock",
                $"It holds {string.Join(", ", resourcesInGroup.Take(3).Select(resource => resource.Name))}{(resourcesInGroup.Count() > 3 ? " and more" : "")}.",
                "Add a delete lock to groups that hold production data."
            ))
            .ToList();
    }

    private static Finding Make(
        string checkID,
        Severity severity,
        string nodeID,
        string title,
        string reason,
        string fix
    )
    {
        return new Finding(checkID, FindingAreas.Management, severity, title, reason, fix, nodeID);
    }
}
