using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// How far one resource can be reached, worked out from settings. Nothing is port-scanned.
public class NetworkExposure
{
    public CloudNode Resource { get; }
    public bool IsPublic { get; }
    public bool IsOpenToAnyone { get; }
    public string AllowedFrom { get; }
    public List<int> OpenManagementPorts { get; }
    public bool HasPrivateLink { get; }

    // False when a setting that decides the answer was not read. IsPublic then only says what is certain.
    public bool IsKnown { get; }
    public bool IsOpenToAllAzure { get; }

    // Sign-in ports of a machine that are open unless a rule we couldn't read closes them.
    public List<int> PossiblyOpenPorts { get; }

    public NetworkExposure(
        CloudNode resource,
        bool isPublic,
        bool isOpenToAnyone,
        string allowedFrom,
        List<int> openManagementPorts,
        bool hasPrivateLink,
        bool isKnown = true,
        bool isOpenToAllAzure = false,
        List<int>? possiblyOpenPorts = null
    )
    {
        Resource = resource;
        IsPublic = isPublic;
        IsOpenToAnyone = isOpenToAnyone;
        AllowedFrom = allowedFrom;
        OpenManagementPorts = openManagementPorts;
        HasPrivateLink = hasPrivateLink;
        IsKnown = isKnown;
        IsOpenToAllAzure = isOpenToAllAzure;
        PossiblyOpenPorts = possiblyOpenPorts ?? [];
    }
}

public static class NetworkExposureFinder
{
    public const string AnyAddress = "Any address";
    public const string MostAddresses = "Half of all addresses or more";
    public const string PrivateOnly = "Private only";
    public const string RulesNotRead = "Not known, because its firewall rules were not read";
    public const string NetworkNotRead = "Not known, because its network settings were not read";
    public const string PerimeterDecides = "Not known, because a network security perimeter decides";
    public const string AllAzureServices = "0.0.0.0-0.0.0.0";

    // How the scanner describes the ways to a machine that are not a public address of its own.
    public const string PrivateIPsList = "privateIPs";
    public const string SecurityGroupsList = "applicationSecurityGroups";
    public const string LoadBalancersList = "loadBalancers";
    public const string ForwardsToKind = "forwardsTo";
    public const string PortsSetting = "ports";

    // Ports for signing in to machines and databases, which should never face the internet.
    public static readonly SortedDictionary<int, string> ManagementPorts = new()
    {
        [22] = "SSH",
        [23] = "Telnet",
        [445] = "file sharing",
        [1433] = "SQL Server",
        [3306] = "MySQL",
        [3389] = "Remote Desktop",
        [5432] = "PostgreSQL",
        [5985] = "WinRM",
        [5986] = "WinRM",
        [6379] = "Redis",
        [9200] = "Elasticsearch",
        [27017] = "MongoDB",
    };

    private static readonly List<string> TypesWithPublicAccess =
    [
        .. ResourceTypes.Machines, ResourceTypes.WebApp, .. ResourceTypes.Sensitive,
    ];

    // Here the address 0.0.0.0 stands for every machine in Azure, whoever owns it.
    private static readonly List<string> TypesWithAllAzureRule =
    [
        ResourceTypes.SqlServer, ResourceTypes.PostgreSql, ResourceTypes.MySql, ResourceTypes.CosmosDB,
    ];
    private static readonly List<string> AllAzureTexts = [AllAzureServices, "0.0.0.0", "0.0.0.0/32"];

    // Several parts of a report ask about the same snapshot, and large tenants have thousands of machines.
    private static readonly ConditionalWeakTable<TenantGraph, ConcurrentDictionary<string, NetworkExposure>>
        KnownExposures = [];
    private static readonly ConditionalWeakTable<TenantGraph, MachineNetwork> MachineNetworks = [];

    public static List<NetworkExposure> FindAll(TenantGraph graph)
    {
        return graph
            .GetNodes(NodeTypes.Resource)
            .Where(resource =>
                TypesWithPublicAccess.Contains(resource.GetSetting(SettingNames.ResourceType) ?? "")
            )
            // The machines of a flexible scale set are in the list themselves.
            .Where(resource =>
                !resource.IsResourceType(ResourceTypes.ScaleSet)
                || resource.GetList(ResourceMapper.NetworkInterfacesList).Count > 0
            )
            .Select(resource => Find(graph, resource))
            .ToList();
    }

    public static NetworkExposure Find(TenantGraph graph, CloudNode resource)
    {
        ConcurrentDictionary<string, NetworkExposure> exposures = KnownExposures.GetOrCreateValue(graph);
        return exposures.GetOrAdd(resource.ID, _ => WorkOut(graph, resource));
    }

    /// Whether these rules let most of the internet reach the port on at least one address.
    public static bool IsOpenToAnyone(CloudNode ruleSet, int port)
    {
        return new NetworkRuleSet(ruleSet).IsOpenToAnyone(port);
    }

    private static NetworkExposure WorkOut(TenantGraph graph, CloudNode resource)
    {
        bool hasPrivateLink = graph.GetIncoming(resource.ID, EdgeKinds.PrivateLink).Count > 0;
        if (ResourceTypes.Machines.Any(resource.IsResourceType))
        {
            MachineNetwork network = MachineNetworks.GetValue(
                graph,
                indexedGraph => new MachineNetwork(indexedGraph)
            );
            return FindForMachine(network, resource, hasPrivateLink);
        }
        if (
            HasText(resource, SettingNames.PublicNetworkAccess, "Disabled")
            || resource.IsSettingTrue(SettingNames.PrivateCluster)
        )
        {
            return new NetworkExposure(resource, false, false, PrivateOnly, [], hasPrivateLink);
        }
        if (HasText(resource, SettingNames.PublicNetworkAccess, "SecuredByPerimeter"))
        {
            return MakeUnknown(resource, PerimeterDecides, hasPrivateLink);
        }
        return FindForFirewall(resource, hasPrivateLink);
    }

    private static NetworkExposure FindForFirewall(CloudNode resource, bool hasPrivateLink)
    {
        string resourceType = resource.GetSetting(SettingNames.ResourceType) ?? "";
        List<string> allowedTexts = resource.GetList(SettingNames.AllowedIPRanges);
        bool hasSeparateRules = ResourceTypes.HasSeparateRules.Contains(resourceType);
        if (
            hasSeparateRules
            && allowedTexts.Count == 0
            && resource.GetSetting(SettingNames.DefaultAction) == null
        )
        {
            return MakeUnknown(resource, RulesNotRead, hasPrivateLink);
        }
        bool isLimitedByRanges = hasSeparateRules || resourceType == ResourceTypes.Kubernetes;
        bool isLimited =
            HasText(resource, SettingNames.DefaultAction, "Deny")
            || (isLimitedByRanges && allowedTexts.Count > 0);
        if (!isLimited)
        {
            return new NetworkExposure(resource, true, true, AnyAddress, [], hasPrivateLink);
        }

        List<string> allAzureTexts = TypesWithAllAzureRule.Contains(resourceType) ? AllAzureTexts : [];
        List<string> ownTexts = allowedTexts.Except(allAzureTexts).ToList();
        bool isOpenToAllAzure = ownTexts.Count < allowedTexts.Count;
        List<AddressRange> ownRanges = ownTexts.SelectMany(AddressRange.Parse).ToList();
        bool isOpenToAnyone = AddressRange.CoversInternet(ownRanges);
        List<string> sources = [];
        if (isOpenToAnyone)
        {
            sources.Add(DescribeWideRanges(ownRanges));
        }
        else if (ownTexts.Count > 0)
        {
            sources.Add(ownTexts.Count == 1 ? "1 IP range" : $"{ownTexts.Count} IP ranges");
        }
        if (isOpenToAllAzure)
        {
            sources.Add("all Azure customers");
        }
        return new NetworkExposure(
            resource,
            sources.Count > 0,
            isOpenToAnyone,
            sources.Count > 0 ? string.Join(", ", sources) : DescribeNoRanges(resourceType),
            [],
            hasPrivateLink,
            true,
            isOpenToAllAzure
        );
    }

    private static string DescribeWideRanges(List<AddressRange> ranges)
    {
        // A range such as 0.0.0.1-255.255.255.255 leaves out nothing that matters.
        const double AlmostEverything = 0.99;
        bool coversAlmostEverything =
            AddressRange.GetInternetShare(ranges, false) >= AlmostEverything
            || AddressRange.GetInternetShare(ranges, true) >= AlmostEverything;
        return coversAlmostEverything ? AnyAddress : MostAddresses;
    }

    private static string DescribeNoRanges(string resourceType)
    {
        bool isDatabaseServer =
            resourceType is ResourceTypes.SqlServer or ResourceTypes.PostgreSql or ResourceTypes.MySql;
        return isDatabaseServer ? "No address" : "Chosen networks";
    }

    private static NetworkExposure FindForMachine(
        MachineNetwork network,
        CloudNode machine,
        bool hasPrivateLink
    )
    {
        MachineOpenings openings = network.FindOpenings(machine);
        if (openings.OpenPorts.Count > 0)
        {
            string portText = openings.OpenPorts.Count == 1 ? "port" : "ports";
            return new NetworkExposure(
                machine,
                true,
                true,
                $"{AnyAddress}, {portText} {string.Join(", ", openings.OpenPorts)}",
                openings.OpenPorts,
                hasPrivateLink
            );
        }
        if (!openings.IsKnown)
        {
            return new NetworkExposure(
                machine,
                openings.HasWayIn,
                false,
                openings.HasWayIn
                    ? "Has a way in from outside, but not all of its network rules were read"
                    : NetworkNotRead,
                [],
                hasPrivateLink,
                false,
                possiblyOpenPorts: openings.PossiblyOpenPorts
            );
        }
        return new NetworkExposure(
            machine,
            openings.HasWayIn,
            false,
            openings.HasWayIn
                ? "Has a way in from outside, no sign-in port open to everyone"
                : PrivateOnly,
            [],
            hasPrivateLink
        );
    }

    private static NetworkExposure MakeUnknown(CloudNode resource, string reason, bool hasPrivateLink)
    {
        return new NetworkExposure(resource, false, false, reason, [], hasPrivateLink, false);
    }

    private static bool HasText(CloudNode resource, string settingName, string expectedText)
    {
        return string.Equals(
            resource.GetSetting(settingName),
            expectedText,
            StringComparison.OrdinalIgnoreCase
        );
    }
}
