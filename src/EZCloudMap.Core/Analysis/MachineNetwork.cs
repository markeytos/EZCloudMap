using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// Finds the ways from the internet to virtual machines. Indexed once for a whole snapshot.
public class MachineNetwork
{
    private const string OpenByDefaultTier = "basic";

    private readonly TenantGraph _graph;
    private readonly Dictionary<string, NetworkRuleSet> _ruleSets = [];
    private readonly Dictionary<string, List<string>> _ruleSetIDsBySubnet = [];

    public MachineNetwork(TenantGraph graph)
    {
        _graph = graph;
        foreach (CloudNode ruleSet in graph.GetResources(ResourceTypes.NetworkSecurityGroup))
        {
            _ruleSets[ruleSet.ID] = new NetworkRuleSet(ruleSet);
            foreach (string subnetID in ruleSet.GetList(ResourceMapper.AppliesToList))
            {
                if (!_ruleSetIDsBySubnet.TryGetValue(subnetID, out List<string>? ruleSetIDs))
                {
                    ruleSetIDs = [];
                    _ruleSetIDsBySubnet[subnetID] = ruleSetIDs;
                }
                ruleSetIDs.Add(ruleSet.ID);
            }
        }
    }

    public MachineOpenings FindOpenings(CloudNode machine)
    {
        List<string> interfaceIDs = machine.GetList(ResourceMapper.NetworkInterfacesList);
        // Every machine has a network interface, so none at all means it was not read.
        bool isKnown = interfaceIDs.Count > 0;
        bool hasWayIn = false;
        SortedSet<int> openPorts = [];
        SortedSet<int> possiblyOpenPorts = [];
        foreach (string interfaceID in interfaceIDs)
        {
            CloudNode? networkInterface = _graph.Find(interfaceID);
            if (networkInterface == null)
            {
                isKnown = false;
                continue;
            }
            List<InternetRoute> internetRoutes = FindInternetRoutes(networkInterface);
            if (internetRoutes.Count == 0)
            {
                continue;
            }
            List<NetworkRuleSet> ruleSets = GetRuleSets(networkInterface);
            List<NetworkTarget> targets = GetTargets(networkInterface);
            foreach (InternetRoute internetRoute in internetRoutes)
            {
                hasWayIn |= internetRoute.IsRead;
                isKnown &= internetRoute.IsRead;
                foreach (int port in NetworkExposureFinder.ManagementPorts.Keys.Where(internetRoute.LeadsTo))
                {
                    if (internetRoute.IsRead && IsOpen(internetRoute, port, ruleSets, targets, false))
                    {
                        openPorts.Add(port);
                    }
                    else if (IsOpen(internetRoute, port, ruleSets, targets, true))
                    {
                        possiblyOpenPorts.Add(port);
                        isKnown = false;
                    }
                }
            }
        }
        return new MachineOpenings(
            hasWayIn,
            isKnown,
            openPorts.ToList(),
            possiblyOpenPorts.Except(openPorts).ToList()
        );
    }

    private List<InternetRoute> FindInternetRoutes(CloudNode networkInterface)
    {
        List<InternetRoute> internetRoutes = [];
        foreach (string addressID in networkInterface.GetList(ResourceMapper.PublicIPsList))
        {
            CloudNode? address = _graph.Find(addressID);
            List<AddressRange> ranges = AddressRange.Parse(
                address?.GetSetting(SettingNames.PublicIPAddress) ?? ""
            );
            // An address without a value yet, or that could not be read, may be of either kind.
            List<bool> addressFamilies =
                ranges.Count == 0 ? [false, true] : ranges.Select(range => range.IsIPv6).ToList();
            internetRoutes.Add(new InternetRoute(true, address?.GetSetting(SettingNames.Tier), ["*"], addressFamilies));
        }
        foreach (string balancerID in networkInterface.GetList(NetworkExposureFinder.LoadBalancersList))
        {
            if (_graph.Find(balancerID) == null)
            {
                internetRoutes.Add(new InternetRoute(false, null, ["*"], [false, true]));
            }
        }
        internetRoutes.AddRange(FindForwardingTo(networkInterface.ID, true));

        // A load balancer can name an address that no known interface has. Only an interface whose
        // own addresses are not known can be the one that is meant.
        string? networkID = CloudIDs.GetContainer(networkInterface.GetSetting(SettingNames.SubnetID) ?? "");
        bool hasKnownAddresses =
            networkInterface.GetList(NetworkExposureFinder.PrivateIPsList).Count > 0;
        if (networkID != null && !hasKnownAddresses)
        {
            internetRoutes.AddRange(FindForwardingTo(networkID, false));
        }
        return internetRoutes;
    }

    private List<InternetRoute> FindForwardingTo(string targetID, bool isCertain)
    {
        return _graph
            .GetIncoming(targetID, NetworkExposureFinder.ForwardsToKind)
            .Select(forwarding => new InternetRoute(
                isCertain,
                _graph.Find(forwarding.From)?.GetSetting(SettingNames.Tier),
                (forwarding.Settings.GetValueOrDefault(NetworkExposureFinder.PortsSetting) ?? "*")
                    .Split(',')
                    .ToList(),
                [false, true]
            ))
            .ToList();
    }

    private List<NetworkRuleSet> GetRuleSets(CloudNode networkInterface)
    {
        List<string> ruleSetIDs = [];
        bool isSubnetRead = true;
        string? ownRuleSetID = networkInterface.GetSetting(SettingNames.NetworkSecurityGroup);
        if (ownRuleSetID != null)
        {
            ruleSetIDs.Add(ownRuleSetID);
        }
        string subnetID = networkInterface.GetSetting(SettingNames.SubnetID) ?? "";
        if (_ruleSetIDsBySubnet.TryGetValue(subnetID, out List<string>? subnetRuleSetIDs))
        {
            ruleSetIDs.AddRange(subnetRuleSetIDs);
        }
        else
        {
            isSubnetRead = HasNoRules(subnetID);
        }
        List<NetworkRuleSet> ruleSets = ruleSetIDs
            .Distinct()
            .Select(ruleSetID => _ruleSets.GetValueOrDefault(ruleSetID) ?? NetworkRuleSet.Unreadable)
            .ToList();
        if (!isSubnetRead)
        {
            ruleSets.Add(NetworkRuleSet.Unreadable);
        }
        return ruleSets;
    }

    private bool HasNoRules(string subnetID)
    {
        CloudNode? network = subnetID == "" ? null : _graph.Find(CloudIDs.GetContainer(subnetID));
        return network != null
            && network
                .GetList(SettingNames.SubnetsWithoutRules)
                .Contains(subnetID.Split('/').Last(), StringComparer.OrdinalIgnoreCase);
    }

    private static List<NetworkTarget> GetTargets(CloudNode networkInterface)
    {
        List<string> securityGroupIDs = networkInterface.GetList(NetworkExposureFinder.SecurityGroupsList);
        List<NetworkTarget> targets = networkInterface
            .GetList(NetworkExposureFinder.PrivateIPsList)
            .Select(privateIP => new NetworkTarget(privateIP, securityGroupIDs))
            .ToList();
        return targets.Count == 0 ? [NetworkTarget.Unknown] : targets;
    }

    private static bool IsOpen(
        InternetRoute internetRoute,
        int port,
        List<NetworkRuleSet> ruleSets,
        List<NetworkTarget> targets,
        bool countsUnreadAsOpen
    )
    {
        if (ruleSets.Count == 0)
        {
            // Without rules, a Basic public address lets everything in and a Standard one nothing.
            return internetRoute.Tier == null
                ? countsUnreadAsOpen
                : internetRoute.Tier.Equals(OpenByDefaultTier, StringComparison.OrdinalIgnoreCase);
        }
        foreach (NetworkTarget target in targets)
        {
            foreach (bool isIPv6 in internetRoute.AddressFamilies.Where(target.CanHaveFamily))
            {
                List<AddressRange> allowed = [AddressRange.GetInternet(isIPv6)];
                foreach (NetworkRuleSet ruleSet in ruleSets)
                {
                    allowed = AddressRange.Intersect(
                        allowed,
                        ruleSet.FindAllowed(port, isIPv6, target, countsUnreadAsOpen)
                    );
                }
                if (AddressRange.CoversInternet(allowed))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private class InternetRoute
    {
        public bool IsRead { get; }
        public string? Tier { get; }
        public List<bool> AddressFamilies { get; }
        private readonly List<string> _ports;

        public InternetRoute(bool isRead, string? tier, List<string> ports, List<bool> addressFamilies)
        {
            IsRead = isRead;
            Tier = tier;
            _ports = ports;
            AddressFamilies = addressFamilies;
        }

        public bool LeadsTo(int port)
        {
            return _ports.Any(portRange => InboundRule.IsPortInRange(port, portRange));
        }
    }
}

public class MachineOpenings
{
    public bool HasWayIn { get; }
    public bool IsKnown { get; }
    public List<int> OpenPorts { get; }

    // Open unless a rule we couldn't read closes them.
    public List<int> PossiblyOpenPorts { get; }

    public MachineOpenings(
        bool hasWayIn,
        bool isKnown,
        List<int> openPorts,
        List<int> possiblyOpenPorts
    )
    {
        HasWayIn = hasWayIn;
        IsKnown = isKnown;
        OpenPorts = openPorts;
        PossiblyOpenPorts = possiblyOpenPorts;
    }
}
