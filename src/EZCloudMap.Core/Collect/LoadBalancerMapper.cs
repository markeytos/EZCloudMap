using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Finds which network interfaces a load balancer passes internet traffic to, and on which ports.
public class LoadBalancerMapper
{
    private const string EveryPort = "*";

    private readonly ILookup<string, CloudNode> _interfacesByPrivateIP;

    public LoadBalancerMapper(List<CloudNode> networkInterfaces)
    {
        _interfacesByPrivateIP = networkInterfaces
            .SelectMany(networkInterface =>
                networkInterface
                    .GetList(NetworkExposureFinder.PrivateIPsList)
                    .Select(privateIP => KeyValuePair.Create(privateIP, networkInterface))
            )
            .ToLookup(address => address.Key, address => address.Value);
    }

    public List<CloudEdge> MapForwarding(string balancerID, JsonElement balancer)
    {
        List<string> publicFrontendIDs = balancer
            .GetItems("properties.frontendIPConfigurations")
            .Where(frontend =>
                frontend.GetText("properties.publicIPAddress.id") != null
                || frontend.GetText("properties.publicIPPrefix.id") != null
            )
            .Select(frontend => CloudIDs.ForAzure(frontend.GetText("id")!))
            .ToList();
        Dictionary<string, List<string>> targetIDsByPool = balancer
            .GetItems("properties.backendAddressPools")
            .ToDictionary(pool => CloudIDs.ForAzure(pool.GetText("id")!), GetTargetIDs);
        SortedDictionary<string, SortedSet<string>> portsByInterface = new(StringComparer.Ordinal);
        List<JsonElement> publicRules = balancer
            .GetItems("properties.loadBalancingRules")
            .Concat(balancer.GetItems("properties.inboundNatRules"))
            .Where(rule =>
                rule.GetText("properties.frontendIPConfiguration.id") is { } frontendID
                && publicFrontendIDs.Contains(CloudIDs.ForAzure(frontendID))
            )
            .ToList();
        foreach (JsonElement rule in publicRules)
        {
            foreach (string interfaceID in FindTargets(rule, targetIDsByPool))
            {
                if (!portsByInterface.TryGetValue(interfaceID, out SortedSet<string>? ports))
                {
                    ports = new SortedSet<string>(StringComparer.Ordinal);
                    portsByInterface[interfaceID] = ports;
                }
                ports.Add(GetBackendPort(rule));
            }
        }
        return portsByInterface
            .Select(target =>
                new CloudEdge(
                    balancerID,
                    target.Key,
                    NetworkExposureFinder.ForwardsToKind,
                    "forwards to"
                ).With(
                    NetworkExposureFinder.PortsSetting,
                    target.Value.Contains(EveryPort) ? EveryPort : string.Join(',', target.Value)
                )
            )
            .ToList();
    }

    private static List<string> FindTargets(
        JsonElement rule,
        Dictionary<string, List<string>> targetIDsByPool
    )
    {
        // Older rules name one pool, newer ones a list, and a rule for one machine names its interface.
        List<string> targets = rule.GetItems("properties.backendAddressPools")
            .Select(pool => pool.GetText("id"))
            .Append(rule.GetText("properties.backendAddressPool.id"))
            .Where(poolID => poolID != null)
            .SelectMany(poolID => targetIDsByPool.GetValueOrDefault(CloudIDs.ForAzure(poolID!)) ?? [])
            .ToList();
        string? singleTarget = ToInterfaceID(rule.GetText("properties.backendIPConfiguration.id"));
        if (singleTarget != null)
        {
            targets.Add(singleTarget);
        }
        return targets.Distinct().ToList();
    }

    private List<string> GetTargetIDs(JsonElement pool)
    {
        List<string> targetsByAddress = pool.GetItems("properties.loadBalancerBackendAddresses")
            .Where(address => address.GetText("properties.networkInterfaceIPConfiguration.id") == null)
            .SelectMany(address =>
                FindByAddress(address, pool.GetText("properties.virtualNetwork.id"))
            )
            .ToList();
        return pool.GetItems("properties.backendIPConfigurations")
            .Select(configuration => configuration.GetText("id"))
            .Concat(
                pool.GetItems("properties.loadBalancerBackendAddresses")
                    .Select(address => address.GetText("properties.networkInterfaceIPConfiguration.id"))
            )
            .Select(ToInterfaceID)
            .Where(interfaceID => interfaceID != null)
            .Select(interfaceID => interfaceID!)
            .Concat(targetsByAddress)
            .Distinct()
            .ToList();
    }

    /// The interfaces with this address. When there are none, the whole network is the target,
    /// because the address may belong to a scale set, whose interfaces Azure doesn't list.
    private List<string> FindByAddress(JsonElement address, string? poolNetworkID)
    {
        string? subnetID = address.GetText("properties.subnet.id");
        string? networkID =
            address.GetText("properties.virtualNetwork.id")
            ?? poolNetworkID
            ?? (subnetID == null ? null : CloudIDs.GetContainer(CloudIDs.ForAzure(subnetID)));
        string? cloudNetworkID = networkID == null ? null : CloudIDs.ForAzure(networkID);
        List<string> interfaceIDs = _interfacesByPrivateIP[address.GetText("properties.ipAddress") ?? ""]
            .Where(networkInterface => cloudNetworkID == null || IsInNetwork(networkInterface, cloudNetworkID))
            .Select(networkInterface => networkInterface.ID)
            .ToList();
        return interfaceIDs.Count == 0 && cloudNetworkID != null ? [cloudNetworkID] : interfaceIDs;
    }

    private static bool IsInNetwork(CloudNode networkInterface, string networkID)
    {
        string? subnetID = networkInterface.GetSetting(SettingNames.SubnetID);
        return subnetID != null && CloudIDs.GetContainer(subnetID) == networkID;
    }

    private static string? ToInterfaceID(string? configurationID)
    {
        if (configurationID == null)
        {
            return null;
        }
        string cloudID = CloudIDs.ForAzure(configurationID);
        // Interfaces of scale sets come and go, so the set itself stands for all of them.
        int machineIndex = cloudID.IndexOf("/virtualmachines/", StringComparison.Ordinal);
        bool isInScaleSet = machineIndex >= 0 && cloudID.Contains($"/{ResourceTypes.ScaleSet}/");
        return isInScaleSet ? cloudID[..machineIndex] : CloudIDs.GetContainer(cloudID);
    }

    private static string GetBackendPort(JsonElement rule)
    {
        string backendPort = rule.GetText("properties.backendPort") ?? "0";
        // Port 0 means that the rule passes on every port.
        string port = backendPort == "0" ? EveryPort : backendPort;
        bool isOnlyUdp = string.Equals(
            rule.GetText("properties.protocol"),
            "Udp",
            StringComparison.OrdinalIgnoreCase
        );
        return isOnlyUdp ? $"{port}/udp" : port;
    }
}
