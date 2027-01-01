using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis.Checks;

public static class NetworkChecks
{
    /// How bad it is that any address can reach this.
    public static Severity GetSeverityWhenOpen(NetworkExposure exposure)
    {
        bool holdsSecretsOrSignIns =
            exposure.OpenManagementPorts.Count > 0
            || exposure.Resource.IsResourceType(ResourceTypes.KeyVault)
            || exposure.Resource.IsResourceType(ResourceTypes.SqlServer);
        return holdsSecretsOrSignIns ? Severity.High : Severity.Medium;
    }

    public static List<Finding> Run(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (NetworkExposure exposure in NetworkExposureFinder.FindAll(graph))
        {
            CloudNode resource = exposure.Resource;
            string friendlyType = ResourceTypes.GetFriendlyName(
                resource.GetSetting(SettingNames.ResourceType)
            );
            if (exposure.OpenManagementPorts.Count > 0)
            {
                string portNames = string.Join(
                    ", ",
                    exposure.OpenManagementPorts.Select(port =>
                        $"{port} ({NetworkExposureFinder.ManagementPorts[port]})"
                    )
                );
                findings.Add(
                    new Finding(
                        "net-management-port",
                        FindingAreas.Network,
                        Severity.High,
                        $"{resource.Name} accepts sign-ins from the whole internet",
                        $"Open to any address: {portNames}. These ports are attacked all day, every day.",
                        "Close the port and use a private connection, or allow only your own addresses.",
                        resource.ID
                    )
                );
            }
            else if (exposure.PossiblyOpenPorts.Count > 0)
            {
                findings.Add(
                    new Finding(
                        "net-management-port-unknown",
                        FindingAreas.Network,
                        Severity.Medium,
                        $"{resource.Name} may accept sign-ins from the whole internet",
                        $"Open unless a network rule we couldn’t read closes it: {string.Join(", ", exposure.PossiblyOpenPorts)}.",
                        "Check its network rules, and let EZCloudMap read its network so the next scan can tell.",
                        resource.ID
                    )
                );
            }
            else if (exposure.HasPrivateLink && exposure.IsPublic && TenantGraph.IsSensitive(resource))
            {
                findings.Add(
                    new Finding(
                        "net-private-link-bypass",
                        FindingAreas.Network,
                        exposure.IsOpenToAnyone ? Severity.High : Severity.Medium,
                        $"{resource.Name} has a private link, but public access is still on",
                        $"The private link adds a way in without closing the old one. Allowed from: {exposure.AllowedFrom}.",
                        "Set public network access to disabled.",
                        resource.ID
                    )
                );
            }
            else if (exposure.IsOpenToAnyone && TenantGraph.IsSensitive(resource))
            {
                findings.Add(
                    new Finding(
                        "net-open-to-all",
                        FindingAreas.Network,
                        GetSeverityWhenOpen(exposure),
                        $"{friendlyType} {resource.Name} has no network limit",
                        $"Allowed from: {exposure.AllowedFrom}. A stolen credential works from almost anywhere.",
                        "Allow only the networks that need it, or use a private link.",
                        resource.ID
                    )
                );
            }
            if (exposure.IsOpenToAllAzure)
            {
                findings.Add(
                    new Finding(
                        "net-all-azure",
                        FindingAreas.Network,
                        Severity.Medium,
                        $"{resource.Name} accepts traffic from every Azure customer",
                        "The address 0.0.0.0, or “Allow Azure services”, includes virtual machines that belong to other companies.",
                        "Turn it off, and use a private link or named networks.",
                        resource.ID
                    )
                );
            }
        }
        findings.AddRange(FindOpenRuleSets(graph));
        findings.AddRange(FindSubnetsWithoutRules(graph));
        return findings;
    }

    private static List<Finding> FindOpenRuleSets(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (CloudNode ruleSet in graph.GetResources(ResourceTypes.NetworkSecurityGroup))
        {
            List<int> openPorts = NetworkExposureFinder
                .ManagementPorts.Keys.Where(port =>
                    NetworkExposureFinder.IsOpenToAnyone(ruleSet, port)
                )
                .ToList();
            if (openPorts.Count == 0)
            {
                continue;
            }
            findings.Add(
                new Finding(
                    "net-open-rule",
                    FindingAreas.Network,
                    Severity.Medium,
                    $"The rules in {ruleSet.Name} allow sign-in ports from any address",
                    $"Ports {string.Join(", ", openPorts)}. A machine with a public address behind these rules can be exposed.",
                    "Remove the rule, or limit it to your own addresses.",
                    ruleSet.ID
                )
            );
        }
        return findings;
    }

    private static List<Finding> FindSubnetsWithoutRules(TenantGraph graph)
    {
        return graph
            .GetResources(ResourceTypes.VirtualNetwork)
            .Where(network => network.GetList(SettingNames.SubnetsWithoutRules).Count > 0)
            .Select(network => new Finding(
                "net-subnet-no-rules",
                FindingAreas.Network,
                Severity.Low,
                $"{network.Name} has subnets with no network rules",
                $"Without a network security group: {string.Join(", ", network.GetList(SettingNames.SubnetsWithoutRules))}.",
                "Attach a network security group to each subnet.",
                network.ID
            ))
            .ToList();
    }
}
