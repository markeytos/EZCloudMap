using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

/// Load balancers that name their machines by address, and scale sets, whose interfaces Azure doesn't list.
[TestClass]
public class BackendPoolScanTests
{
    private const string Group = FakeTenant.SubscriptionID + "/resourceGroups/rg1/providers";
    private const string Network = Group + "/Microsoft.Network/virtualNetworks/net1";
    private const string OtherNetwork = Group + "/Microsoft.Network/virtualNetworks/net2";
    private const string ScaleSetInterface =
        """{"name":"nic","properties":{"ipConfigurations":[{"name":"ip","properties":{"subnet":{"id":"NETWORK/subnets/snet1"},"loadBalancerBackendAddressPools":[{"id":"GROUP/Microsoft.Network/loadBalancers/LB1/backendAddressPools/pool1"}]}}]}}""";

    /// One machine with the address 172.16.0.4, one scale set, and a public load balancer for port 22.
    private static async Task<Snapshot> ScanAsync(string pool, string protocol = "Tcp", string scaleSet = "{}")
    {
        string resources = """
            [
              {"id":"GROUP/Microsoft.Compute/virtualMachines/vm1","name":"vm1","type":"microsoft.compute/virtualmachines",
               "properties":{"networkProfile":{"networkInterfaces":[{"id":"GROUP/Microsoft.Network/networkInterfaces/nic1"}]}}},
              {"id":"GROUP/Microsoft.Network/networkInterfaces/nic1","name":"nic1","type":"microsoft.network/networkinterfaces","properties":{"ipConfigurations":[
                {"id":"GROUP/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ip1","properties":{"privateIPAddress":"172.16.0.4","subnet":{"id":"NETWORK/subnets/snet1"}}}]}},
              {"id":"GROUP/Microsoft.Compute/virtualMachineScaleSets/set1","name":"set1","type":"microsoft.compute/virtualmachinescalesets","properties":SCALESET},
              {"id":"GROUP/Microsoft.Network/loadBalancers/LB1","name":"LB1","type":"microsoft.network/loadbalancers","sku":{"name":"Standard"},"properties":{
                "frontendIPConfigurations":[{"id":"GROUP/Microsoft.Network/loadBalancers/LB1/frontendIPConfigurations/front1","properties":{"publicIPAddress":{"id":"/pip1"}}}],
                "backendAddressPools":[{"id":"GROUP/Microsoft.Network/loadBalancers/LB1/backendAddressPools/pool1","properties":POOL}],
                "loadBalancingRules":[{"properties":{"protocol":"PROTOCOL","frontendPort":22,"backendPort":22,
                  "frontendIPConfiguration":{"id":"GROUP/Microsoft.Network/loadBalancers/LB1/frontendIPConfigurations/front1"},
                  "backendAddressPool":{"id":"GROUP/Microsoft.Network/loadBalancers/LB1/backendAddressPools/pool1"}}}]}},
              {"id":"NETWORK","name":"net1","type":"microsoft.network/virtualnetworks",
               "properties":{"subnets":[{"id":"NETWORK/subnets/snet1","name":"snet1","properties":{"networkSecurityGroup":{"id":"GROUP/Microsoft.Network/networkSecurityGroups/nsg1"}}}]}},
              {"id":"GROUP/Microsoft.Network/networkSecurityGroups/nsg1","name":"nsg1","type":"microsoft.network/networksecuritygroups",
               "properties":{"subnets":[{"id":"NETWORK/subnets/snet1"}],"securityRules":[{"name":"ssh","properties":{"priority":100,"access":"Allow","direction":"Inbound",
                 "protocol":"*","sourceAddressPrefix":"*","destinationPortRange":"22","destinationAddressPrefix":"*"}}]}}
            ]
            """
            .Replace("SCALESET", scaleSet)
            .Replace("POOL", pool)
            .Replace("PROTOCOL", protocol)
            .Replace("NETWORK", Network)
            .Replace("GROUP", Group);
        FakeAzureReader reader = FakeTenant.Create().Answer("resources | where type in~", resources);
        return await new TenantScanner(reader, new FakeTimeProvider()).ScanAsync(_ => { }, CancellationToken.None);
    }

    private static string MakePool(string address, string networkID)
    {
        return $$$"""{"loadBalancerBackendAddresses":[{"properties":{"ipAddress":"{{{address}}}","virtualNetwork":{"id":"{{{networkID}}}"} } }]}""";
    }

    private static string MakeScaleSet(string mode, params string[] interfaces)
    {
        return $$$"""
            {"orchestrationMode":"{{{mode}}}","virtualMachineProfile":{"networkProfile":{"networkInterfaceConfigurations":[{{{string.Join(",", interfaces)}}}] } } }
            """;
    }

    private static NetworkExposure? FindExposure(Snapshot snapshot, string name)
    {
        return NetworkExposureFinder.FindAll(new TenantGraph(snapshot)).Find(exposure => exposure.Resource.Name == name);
    }

    [TestMethod]
    [DataRow("172.16.0.4", Network, true)]
    [DataRow("172.16.0.4", OtherNetwork, false)]
    [DataRow("172.16.0.9", Network, false)]
    public async Task ScanFindsMachinesThatAPoolNamesByAddressTest(string address, string networkID, bool isOpen)
    {
        Snapshot snapshot = await ScanAsync(MakePool(address, networkID));

        foreach (Snapshot version in new List<Snapshot> { snapshot, new SnapshotRedactor().Redact(snapshot) })
        {
            TenantGraph graph = new(version);
            NetworkExposure exposure = NetworkExposureFinder.Find(graph, graph.GetResources(ResourceTypes.VirtualMachine).Single());
            Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
            Assert.IsTrue(exposure.IsKnown);
        }
    }

    [TestMethod]
    public async Task ScanFindsMachinesWhenThePoolNamesTheNetworkTest()
    {
        string pool = $$$"""{"virtualNetwork":{"id":"{{{Network}}}"},"loadBalancerBackendAddresses":[{"properties":{"ipAddress":"172.16.0.4"}}]}""";

        Assert.IsTrue(FindExposure(await ScanAsync(pool), "vm1")!.IsOpenToAnyone);
    }

    [TestMethod]
    public async Task AnAddressThatNobodyIsKnownToHaveLeavesDoubtTest()
    {
        string scaleSet = MakeScaleSet("Uniform", ScaleSetInterface);

        Snapshot snapshot = await ScanAsync(MakePool("172.16.0.9", Network), "Tcp", scaleSet);

        NetworkExposure exposure = FindExposure(snapshot, "set1")!;
        Assert.IsFalse(exposure.IsKnown);
        Assert.AreEqual(NetworkExposureFinder.NetworkNotRead, exposure.AllowedFrom);
        CloudNode networkInterface = snapshot.Nodes.Single(node => node.Name == "nic1");
        networkInterface.Lists.Remove(NetworkExposureFinder.PrivateIPsList);
        Assert.IsFalse(FindExposure(snapshot, "vm1")!.IsKnown);
    }

    [TestMethod]
    [DataRow("Tcp", true)]
    [DataRow("All", true)]
    [DataRow("Udp", false)]
    public async Task OnlyTcpRulesLeadToSignInPortsTest(string protocol, bool isOpen)
    {
        NetworkExposure exposure = FindExposure(await ScanAsync(MakePool("172.16.0.4", Network), protocol), "vm1")!;

        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
        Assert.IsTrue(exposure.IsPublic);
        Assert.IsTrue(exposure.IsKnown);
    }

    [TestMethod]
    public async Task AScaleSetBehindALoadBalancerIsReachedTest()
    {
        string pool = """
            {"backendIPConfigurations":[{"id":"GROUP/Microsoft.Compute/virtualMachineScaleSets/set1/virtualMachines/0/networkInterfaces/nic/ipConfigurations/ip"}]}
            """;

        Snapshot snapshot = await ScanAsync(pool, "Tcp", MakeScaleSet("Uniform", ScaleSetInterface));

        CollectionAssert.AreEqual(new List<int> { 22 }, FindExposure(snapshot, "set1")!.OpenManagementPorts);
    }

    [TestMethod]
    public async Task AScaleSetWithSeveralInterfacesIsNotCalledPrivateTest()
    {
        string scaleSet = MakeScaleSet("Uniform", ScaleSetInterface, ScaleSetInterface.Replace("\"nic\"", "\"nic2\""));

        Assert.IsFalse(FindExposure(await ScanAsync("{}", "Tcp", scaleSet), "set1")!.IsKnown);
    }

    [TestMethod]
    public async Task AFlexibleScaleSetLeavesTheAnswerToItsMachinesTest()
    {
        Snapshot snapshot = await ScanAsync("{}", "Tcp", MakeScaleSet("Flexible", ScaleSetInterface));

        Assert.IsNull(FindExposure(snapshot, "set1"));
        Assert.AreEqual(NetworkExposureFinder.PrivateOnly, FindExposure(snapshot, "vm1")!.AllowedFrom);
    }
}
