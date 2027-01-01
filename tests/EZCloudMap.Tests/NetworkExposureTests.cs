using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Analysis.Checks;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Tests;

[TestClass]
public class NetworkExposureTests
{
    private const string Group = "/subscriptions/one/resourcegroups/rg";
    private const string NetworkID = Group + "/providers/microsoft.network/virtualnetworks/vnet";
    private const string SubnetID = NetworkID + "/subnets/servers";
    private const string PrivateIP = "10.0.0.4";
    private static readonly DateTimeOffset ScannedAt = new(2026, 10, 1, 0, 0, 0, TimeSpan.Zero);

    private static string GetID(string resourceType, string name)
    {
        return $"{Group}/providers/{resourceType}/{name}";
    }

    private static CloudNode MakeResource(string resourceType, string name)
    {
        return new CloudNode(GetID(resourceType, name), NodeTypes.Resource, name, Group)
            .With(SettingNames.ResourceType, resourceType);
    }

    private static InboundRule MakeRule(int priority, bool isAllow, string source, string destination = "*")
    {
        return new InboundRule(priority, isAllow, "tcp", source.Split(',').ToList(), ["22"], "rule",
            destination.Split(',').ToList());
    }

    private static CloudNode MakeRuleSet(string name, params InboundRule[] rules)
    {
        return MakeResource(ResourceTypes.NetworkSecurityGroup, name)
            .WithList(SettingNames.InboundRules, rules.Select(rule => rule.ToText()).ToList());
    }

    private static CloudNode MakeInterface(bool hasPublicIP)
    {
        CloudNode networkInterface = MakeResource(ResourceTypes.NetworkInterface, "nic")
            .With(SettingNames.SubnetID, SubnetID)
            .With(SettingNames.NetworkSecurityGroup, GetID(ResourceTypes.NetworkSecurityGroup, "nsg"))
            .WithList(NetworkExposureFinder.PrivateIPsList, [PrivateIP]);
        return hasPublicIP
            ? networkInterface.WithList(
                ResourceMapper.PublicIPsList,
                [GetID(ResourceTypes.PublicIPAddress, "pip")]
            )
            : networkInterface;
    }

    private static CloudNode MakePublicIP(string address, string tier)
    {
        return MakeResource(ResourceTypes.PublicIPAddress, "pip")
            .With(SettingNames.PublicIPAddress, address)
            .With(SettingNames.Tier, tier);
    }

    /// A machine in a subnet without its own rules. The given nodes are added or replace the usual ones.
    private static SnapshotBuilder StartMachine(params CloudNode[] nodes)
    {
        SnapshotBuilder builder = new();
        builder.AddNode(
            MakeResource(ResourceTypes.VirtualMachine, "vm")
                .WithList(
                    ResourceMapper.NetworkInterfacesList,
                    [GetID(ResourceTypes.NetworkInterface, "nic")]
                )
        );
        builder.AddNode(MakeInterface(true));
        builder.AddNode(MakePublicIP("192.0.2.4", "Standard"));
        builder.AddNode(
            MakeResource(ResourceTypes.VirtualNetwork, "vnet")
                .WithList(SettingNames.SubnetsWithoutRules, ["Servers"])
        );
        nodes.ToList().ForEach(builder.AddNode);
        return builder;
    }

    private static NetworkExposure FindMachine(SnapshotBuilder builder)
    {
        TenantGraph graph = new(builder.Build(ScannedAt));
        return NetworkExposureFinder.Find(graph, graph.Find(GetID(ResourceTypes.VirtualMachine, "vm"))!);
    }

    private static NetworkExposure FindResource(CloudNode resource)
    {
        SnapshotBuilder builder = new();
        builder.AddNode(resource);
        return NetworkExposureFinder.Find(new TenantGraph(builder.Build(ScannedAt)), resource);
    }

    private static void AssertOpen(NetworkExposure exposure)
    {
        CollectionAssert.AreEqual(new List<int> { 22 }, exposure.OpenManagementPorts);
        Assert.IsTrue(exposure.IsOpenToAnyone);
        Assert.IsTrue(exposure.IsKnown);
    }

    private static void AssertClosed(NetworkExposure exposure)
    {
        Assert.IsEmpty(exposure.OpenManagementPorts);
        Assert.IsFalse(exposure.IsOpenToAnyone);
        Assert.IsTrue(exposure.IsKnown);
    }

    private static void AssertUnknown(NetworkExposure exposure)
    {
        Assert.IsFalse(exposure.IsKnown);
        Assert.IsFalse(exposure.IsOpenToAnyone);
        Assert.AreNotEqual(NetworkExposureFinder.PrivateOnly, exposure.AllowedFrom);
    }

    [TestMethod]
    [DataRow("*", true)]
    [DataRow("Internet", true)]
    [DataRow("0.0.0.0/1,128.0.0.0/1", true)]
    [DataRow("0.0.0.0-255.255.255.255", true)]
    [DataRow("1.0.0.0/8,2.0.0.0/7,4.0.0.0/6,8.0.0.0/5,16.0.0.0/4,32.0.0.0/3,64.0.0.0/2", false)]
    [DataRow("203.0.113.0/24", false)]
    [DataRow("203.0.113.9", false)]
    [DataRow("VirtualNetwork", false)]
    [DataRow("::/0", false)]
    public void FindAddsUpTheSourcesOfARuleTest(string sources, bool isOpen)
    {
        NetworkExposure exposure = FindMachine(StartMachine(MakeRuleSet("nsg", MakeRule(100, true, sources))));

        if (isOpen)
        {
            AssertOpen(exposure);
        }
        else
        {
            AssertClosed(exposure);
        }
    }

    [TestMethod]
    public void FindAddsUpSeveralRulesTest()
    {
        CloudNode ruleSet = MakeRuleSet("nsg",
            MakeRule(100, true, "0.0.0.0/2"), MakeRule(110, true, "64.0.0.0/2"), MakeRule(120, true, "128.0.0.0/2"));

        AssertOpen(FindMachine(StartMachine(ruleSet)));
    }

    [TestMethod]
    public void FindOnlyLetsADenyCloseWhatItCoversTest()
    {
        AssertOpen(FindMachine(StartMachine(MakeRuleSet("nsg",
            MakeRule(100, false, "::/0"), MakeRule(200, true, "*")))));
        AssertOpen(FindMachine(StartMachine(MakeRuleSet("nsg",
            MakeRule(100, false, "198.51.100.0/24"), MakeRule(200, true, "*")))));
        AssertClosed(FindMachine(StartMachine(MakeRuleSet("nsg",
            MakeRule(100, false, "0.0.0.0/1,128.0.0.0/1"), MakeRule(200, true, "*")))));
        AssertClosed(FindMachine(StartMachine(MakeRuleSet("nsg",
            MakeRule(200, false, "*"), MakeRule(300, true, "*")))));
    }

    [TestMethod]
    public void FindChecksIPv6WhenTheMachineHasAnIPv6AddressTest()
    {
        CloudNode networkInterface = MakeInterface(true)
            .WithList(NetworkExposureFinder.PrivateIPsList, [PrivateIP, "fd00::4"]);
        CloudNode ruleSet = MakeRuleSet("nsg", MakeRule(100, true, "2000::/3"));

        AssertOpen(FindMachine(StartMachine(ruleSet, networkInterface, MakePublicIP("2001:db8::4", "Standard"))));
        AssertClosed(FindMachine(StartMachine(ruleSet, networkInterface)));
    }

    [TestMethod]
    [DataRow("10.0.0.5", true)]
    [DataRow("10.0.1.0/24", true)]
    [DataRow("10.0.0.4", false)]
    [DataRow("10.0.0.0/24", false)]
    [DataRow("VirtualNetwork", false)]
    public void FindReadsTheDestinationOfADenyTest(string destination, bool isOpen)
    {
        NetworkExposure exposure = FindMachine(StartMachine(MakeRuleSet("nsg",
            MakeRule(100, false, "*", destination), MakeRule(200, true, "*"))));

        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
        Assert.IsTrue(exposure.IsKnown);
    }

    [TestMethod]
    public void FindIgnoresAnAllowForAnotherMachineTest()
    {
        AssertClosed(FindMachine(StartMachine(MakeRuleSet("nsg", MakeRule(100, true, "*", "10.0.0.5")))));
    }

    [TestMethod]
    public void FindReadsApplicationSecurityGroupsTest()
    {
        string groupID = GetID("microsoft.network/applicationsecuritygroups", "jump");
        CloudNode ruleSet = MakeRuleSet("nsg", MakeRule(100, true, "*", groupID));
        CloudNode member = MakeInterface(true).WithList(NetworkExposureFinder.SecurityGroupsList, [groupID]);

        AssertOpen(FindMachine(StartMachine(ruleSet, member)));
        AssertClosed(FindMachine(StartMachine(ruleSet)));
    }

    [TestMethod]
    public void FindSaysUnknownWhenTheDestinationCannotBeComparedTest()
    {
        CloudNode withoutPrivateIP = MakeInterface(true);
        withoutPrivateIP.Lists.Remove(NetworkExposureFinder.PrivateIPsList);
        CloudNode ruleSet = MakeRuleSet("nsg", MakeRule(100, false, "*", "10.0.0.5"), MakeRule(200, true, "*"));
        CloudNode oldRuleSet = MakeResource(ResourceTypes.NetworkSecurityGroup, "nsg")
            .WithList(SettingNames.InboundRules, ["00100|deny|tcp|*|22|old", "00200|allow|tcp|*|22|old"]);

        AssertUnknown(FindMachine(StartMachine(ruleSet, withoutPrivateIP)));
        AssertUnknown(FindMachine(StartMachine(oldRuleSet)));
    }

    [TestMethod]
    public void FindNeedsBothRuleSetsToLetTrafficInTest()
    {
        CloudNode closedSubnetRules = MakeRuleSet("nsg-subnet", MakeRule(100, true, "203.0.113.0/24"))
            .WithList(ResourceMapper.AppliesToList, [SubnetID]);
        CloudNode openRules = MakeRuleSet("nsg", MakeRule(100, true, "*"));
        CloudNode openSubnetRules = MakeRuleSet("nsg-subnet", MakeRule(100, true, "*"))
            .WithList(ResourceMapper.AppliesToList, [SubnetID]);

        AssertClosed(FindMachine(StartMachine(openRules, closedSubnetRules)));
        AssertOpen(FindMachine(StartMachine(openRules, openSubnetRules)));
    }

    [TestMethod]
    public void FindSaysUnknownWhenRulesWereNotReadTest()
    {
        CloudNode coveredSubnet = MakeResource(ResourceTypes.VirtualNetwork, "vnet")
            .WithList(SettingNames.Subnets, ["servers"]);
        CloudNode openRules = MakeRuleSet("nsg", MakeRule(100, true, "*"));
        CloudNode brokenRules = MakeResource(ResourceTypes.NetworkSecurityGroup, "nsg")
            .WithList(SettingNames.InboundRules, ["broken"]);

        AssertUnknown(FindMachine(StartMachine()));
        AssertUnknown(FindMachine(StartMachine(brokenRules)));
        AssertUnknown(FindMachine(StartMachine(openRules, coveredSubnet)));
        AssertClosed(FindMachine(StartMachine(MakeRuleSet("nsg"), coveredSubnet)));
    }

    [TestMethod]
    public void FindSaysUnknownWhenTheNetworkInterfaceWasNotReadTest()
    {
        SnapshotBuilder builder = StartMachine();
        builder.RemoveNode(GetID(ResourceTypes.NetworkInterface, "nic"));

        NetworkExposure exposure = FindMachine(builder);

        AssertUnknown(exposure);
        Assert.AreEqual(NetworkExposureFinder.NetworkNotRead, exposure.AllowedFrom);
    }

    [TestMethod]
    public void FindReadsTheTierOfAnAddressWithoutRulesTest()
    {
        CloudNode networkInterface = MakeInterface(true);
        networkInterface.Settings.Remove(SettingNames.NetworkSecurityGroup);

        AssertClosed(FindMachine(StartMachine(networkInterface)));
        AssertUnknown(FindMachine(StartMachine(networkInterface, MakePublicIP("192.0.2.4", ""))));
        NetworkExposure basic = FindMachine(StartMachine(networkInterface, MakePublicIP("192.0.2.4", "Basic")));
        Assert.HasCount(NetworkExposureFinder.ManagementPorts.Count, basic.OpenManagementPorts);
    }

    [TestMethod]
    [DataRow("22,443", true)]
    [DataRow("20-30", true)]
    [DataRow("*", true)]
    [DataRow("443", false)]
    public void FindFollowsLoadBalancersTest(string ports, bool isOpen)
    {
        string balancerID = GetID("microsoft.network/loadbalancers", "lb");
        SnapshotBuilder builder = StartMachine(
            MakeRuleSet("nsg", MakeRule(100, true, "*")),
            MakeInterface(false).WithList(NetworkExposureFinder.LoadBalancersList, [balancerID]),
            MakeResource("microsoft.network/loadbalancers", "lb").With(SettingNames.Tier, "Standard")
        );
        builder.AddEdge(
            new CloudEdge(balancerID, GetID(ResourceTypes.NetworkInterface, "nic"),
                NetworkExposureFinder.ForwardsToKind, "forwards to").With(NetworkExposureFinder.PortsSetting, ports)
        );

        NetworkExposure exposure = FindMachine(builder);

        Assert.IsTrue(exposure.IsPublic);
        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
    }

    [TestMethod]
    public void FindTellsInternalAndUnreadLoadBalancersApartTest()
    {
        string balancerID = GetID("microsoft.network/loadbalancers", "lb");
        CloudNode openRules = MakeRuleSet("nsg", MakeRule(100, true, "*"));
        CloudNode networkInterface = MakeInterface(false)
            .WithList(NetworkExposureFinder.LoadBalancersList, [balancerID]);

        NetworkExposure behindInternal = FindMachine(
            StartMachine(openRules, networkInterface, MakeResource("microsoft.network/loadbalancers", "lb"))
        );
        NetworkExposure behindUnread = FindMachine(StartMachine(openRules, networkInterface));

        Assert.AreEqual(NetworkExposureFinder.PrivateOnly, behindInternal.AllowedFrom);
        AssertUnknown(behindUnread);
    }

    [TestMethod]
    [DataRow("0.0.0.0-255.255.255.255", NetworkExposureFinder.AnyAddress, true)]
    [DataRow("0.0.0.1-255.255.255.255", NetworkExposureFinder.AnyAddress, true)]
    [DataRow("0.0.0.0-127.255.255.255,128.0.0.0-255.255.255.255", NetworkExposureFinder.AnyAddress, true)]
    [DataRow("0.0.0.0-127.255.255.255", NetworkExposureFinder.MostAddresses, true)]
    [DataRow("203.0.113.0-203.0.113.255", "1 IP range", false)]
    public void FindAddsUpDatabaseFirewallRangesTest(string ranges, string allowedFrom, bool isOpen)
    {
        NetworkExposure exposure = FindResource(
            MakeResource(ResourceTypes.SqlServer, "sql")
                .WithList(SettingNames.AllowedIPRanges, ranges.Split(',').ToList())
        );

        Assert.AreEqual(allowedFrom, exposure.AllowedFrom);
        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
    }

    [TestMethod]
    [DataRow("0.0.0.0/0", true)]
    [DataRow("0.0.0.0/32", false)]
    public void FindReadsKubernetesRangesTest(string range, bool isOpen)
    {
        NetworkExposure exposure = FindResource(
            MakeResource(ResourceTypes.Kubernetes, "aks").WithList(SettingNames.AllowedIPRanges, [range])
        );

        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
        Assert.IsFalse(exposure.IsOpenToAllAzure);
    }

    [TestMethod]
    [DataRow(ResourceTypes.SqlServer)]
    [DataRow(ResourceTypes.PostgreSql)]
    [DataRow(ResourceTypes.MySql)]
    [DataRow(ResourceTypes.ServiceBus)]
    [DataRow(ResourceTypes.EventHub)]
    [DataRow(ResourceTypes.Redis)]
    public void FindSaysUnknownUntilSeparateFirewallRulesAreReadTest(string resourceType)
    {
        NetworkExposure unread = FindResource(MakeResource(resourceType, "unread"));
        NetworkExposure closed = FindResource(
            MakeResource(resourceType, "closed").With(SettingNames.DefaultAction, "Deny")
        );

        AssertUnknown(unread);
        Assert.IsFalse(closed.IsPublic);
        Assert.IsTrue(closed.IsKnown);
    }

    [TestMethod]
    public void FindTreatsARedisWithoutRulesAsOpenTest()
    {
        NetworkExposure exposure = FindResource(
            MakeResource(ResourceTypes.Redis, "redis").With(SettingNames.DefaultAction, "Allow")
        );

        Assert.IsTrue(exposure.IsOpenToAnyone);
    }

    [TestMethod]
    public void FindDoesNotCallAPerimeterOpenTest()
    {
        NetworkExposure exposure = FindResource(
            MakeResource(ResourceTypes.KeyVault, "kv")
                .With(SettingNames.PublicNetworkAccess, "SecuredByPerimeter")
        );

        AssertUnknown(exposure);
        Assert.AreEqual(NetworkExposureFinder.PerimeterDecides, exposure.AllowedFrom);
    }

    [TestMethod]
    public void RunReportsACosmosAccountOpenToEveryAzureCustomerTest()
    {
        SnapshotBuilder builder = new();
        builder.AddNode(
            MakeResource(ResourceTypes.CosmosDB, "cosmos")
                .With(SettingNames.DefaultAction, "Deny")
                .WithList(SettingNames.AllowedIPRanges, ["0.0.0.0"])
        );

        List<Finding> findings = NetworkChecks.Run(new TenantGraph(builder.Build(ScannedAt)));

        Assert.AreEqual("cosmos accepts traffic from every Azure customer", findings.Single().Title);
    }

    [TestMethod]
    public void RunReportsOpenRulesPerDestinationTest()
    {
        SnapshotBuilder builder = new();
        builder.AddNode(MakeRuleSet("split", MakeRule(100, true, "0.0.0.0/1,128.0.0.0/1")));
        builder.AddNode(MakeRuleSet("other-closed",
            MakeRule(100, false, "*", "10.0.0.5"), MakeRule(200, true, "*", "10.0.0.4")));
        builder.AddNode(MakeRuleSet("same-closed",
            MakeRule(100, false, "*", "10.0.0.0/24"), MakeRule(200, true, "*", "10.0.0.4")));

        List<string> ruleSetNames = NetworkChecks.Run(new TenantGraph(builder.Build(ScannedAt)))
            .Select(finding => finding.NodeID!.Split('/').Last())
            .Order()
            .ToList();

        CollectionAssert.AreEqual(new List<string> { "other-closed", "split" }, ruleSetNames);
    }

    [TestMethod]
    public void FromJsonKeepsTheDestinationTest()
    {
        JsonElement rule = JsonDocument.Parse(
            """
            {"name":"ssh","properties":{"priority":100,"access":"Deny","protocol":"Tcp","sourceAddressPrefix":"*",
            "destinationPortRange":"22","destinationAddressPrefixes":["10.0.0.4","10.0.0.5"],
            "destinationApplicationSecurityGroups":[{"id":"/Subscriptions/One/asg"}]}}
            """
        ).RootElement;

        InboundRule stored = InboundRule.FromText(InboundRule.FromJson(rule).ToText())!;

        CollectionAssert.AreEqual(
            new List<string> { "10.0.0.4", "10.0.0.5", "/subscriptions/one/asg" },
            stored.Destinations
        );
    }

    [TestMethod]
    public void AMachineThatMayBeOpenIsReportedTest()
    {
        SnapshotBuilder builder = StartMachine(MakeRuleSet("nsg", MakeRule(100, true, "*")));
        // Without the network, nobody knows which rules its subnet has.
        builder.AddNode(MakeResource(ResourceTypes.VirtualNetwork, "vnet"));
        TenantReport report = new(builder.Build(ScannedAt), null, []);

        Finding finding = report.Findings.Single(finding => finding.Key.StartsWith("net-management-port"));
        Assert.AreEqual("vm may accept sign-ins from the whole internet", finding.Title);
        StringAssert.Contains(
            report.Maps.BuildReachOf(CloudIDs.Internet).Summary,
            "1 resource may also be open, because not all network rules were read."
        );
    }

    [TestMethod]
    [DataRow("Deny", "\"sourcePortRange\":\"3389\"", true)]
    [DataRow("Deny", "\"sourcePortRanges\":[\"1000-2000\",\"3000\"]", true)]
    [DataRow("Deny", "\"sourcePortRange\":\"*\"", false)]
    [DataRow("Deny", "\"sourcePortRange\":\"0-65535\"", false)]
    [DataRow("Deny", "\"sourcePortRanges\":[\"1024-65535\",\"0-1023\"]", false)]
    [DataRow("Deny", "\"sourcePortRanges\":[\"0-1023\",\"1025-65535\"]", true)]
    [DataRow("Allow", "\"sourcePortRange\":\"3389\"", true)]
    public void ARuleForSomeSourcePortsKeepsNobodyOutTest(string access, string sourcePorts, bool isOpen)
    {
        const string rule =
            """{"name":"r","properties":{"priority":PRIORITY,"access":"ACCESS","direction":"Inbound","protocol":"Tcp","sourceAddressPrefix":"*",PORTS,"destinationPortRange":"22","destinationAddressPrefix":"*"}}""";
        string first = rule.Replace("PRIORITY", "100").Replace("ACCESS", access).Replace("PORTS", sourcePorts);
        string second = rule.Replace("PRIORITY", "200").Replace("ACCESS", access == "Deny" ? "Allow" : "Deny")
            .Replace("PORTS", "\"sourcePortRange\":\"*\"");
        using JsonDocument securityGroup = JsonDocument.Parse(
            $$"""{"id":"{{Group}}/nsg","name":"nsg","type":"{{ResourceTypes.NetworkSecurityGroup}}","properties":{"securityRules":[{{first}},{{second}}]} }"""
        );

        CloudNode ruleSet = ResourceMapper.MapResource(securityGroup.RootElement);

        Assert.AreEqual(isOpen, NetworkExposureFinder.IsOpenToAnyone(ruleSet, 22));
    }
}
