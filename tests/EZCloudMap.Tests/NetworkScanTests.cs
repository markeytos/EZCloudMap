using System.Text;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

/// Scans a machine behind a load balancer and follows the way in through to the answer.
[TestClass]
public class NetworkScanTests
{
    private const string Group = FakeTenant.SubscriptionID + "/resourceGroups/rg1/providers";
    private const string Balancer = Group + "/Microsoft.Network/loadBalancers/LB1";
    private const string Interface = Group + "/Microsoft.Network/networkInterfaces/nic1";
    private const string Subnet = Group + "/Microsoft.Network/virtualNetworks/net1/subnets/snet1";
    private const string SecurityGroup = Group + "/Microsoft.Network/applicationSecurityGroups/asg1";
    private const string PublicFrontend =
        """{"id":"BALANCER/frontendIPConfigurations/front1","properties":{"publicIPAddress":{"id":"/pip1"}}}""";
    private const string PrivateFrontend =
        """{"id":"BALANCER/frontendIPConfigurations/front1","properties":{"privateIPAddress":"10.1.0.9"}}""";
    private const string NatRule =
        """ "inboundNatRules":[{"properties":{"frontendIPConfiguration":{"id":"BALANCER/frontendIPConfigurations/front1"},"backendIPConfiguration":{"id":"INTERFACE/ipConfigurations/ip1"},"frontendPort":50001,"backendPort":22}}] """;
    private const string PoolRule =
        """ "loadBalancingRules":[{"properties":{"frontendIPConfiguration":{"id":"BALANCER/frontendIPConfigurations/front1"},"backendAddressPool":{"id":"BALANCER/backendAddressPools/pool1"},"frontendPort":443,"backendPort":8443}}] """;
    private const string EveryPortRule =
        """ "loadBalancingRules":[{"properties":{"frontendIPConfiguration":{"id":"BALANCER/frontendIPConfigurations/front1"},"backendAddressPools":[{"id":"BALANCER/backendAddressPools/pool1"}],"backendPort":0}}] """;

    private static async Task<Snapshot> ScanAsync(string frontend, string balancerRules, string destination)
    {
        string resources = """
            [
              {"id":"GROUP/Microsoft.Compute/virtualMachines/vm1","name":"vm1","type":"microsoft.compute/virtualmachines",
               "properties":{"networkProfile":{"networkInterfaces":[{"id":"INTERFACE"}]}}},
              {"id":"INTERFACE","name":"nic1","type":"microsoft.network/networkinterfaces","properties":{"ipConfigurations":[
                {"id":"INTERFACE/ipConfigurations/ip1","properties":{"privateIPAddress":"172.16.0.4","subnet":{"id":"SUBNET"},
                  "applicationSecurityGroups":[{"id":"ASG"}],
                  "loadBalancerBackendAddressPools":[{"id":"BALANCER/backendAddressPools/pool1"}],
                  "loadBalancerInboundNatRules":[{"id":"BALANCER/inboundNatRules/ssh"}]}}]}},
              {"id":"BALANCER","name":"LB1","type":"microsoft.network/loadbalancers","sku":{"name":"Standard"},"properties":{
                "frontendIPConfigurations":[FRONTEND],
                "backendAddressPools":[{"id":"BALANCER/backendAddressPools/pool1","properties":{"backendIPConfigurations":[
                  {"id":"INTERFACE/ipConfigurations/ip1"},
                  {"id":"GROUP/Microsoft.Compute/virtualMachineScaleSets/set1/virtualMachines/0/networkInterfaces/nic/ipConfigurations/ip"}]}}],
                RULES}},
              {"id":"GROUP/Microsoft.Network/virtualNetworks/net1","name":"net1","type":"microsoft.network/virtualnetworks",
               "properties":{"subnets":[{"id":"SUBNET","name":"snet1","properties":{"networkSecurityGroup":{"id":"GROUP/Microsoft.Network/networkSecurityGroups/nsg1"}}}]}},
              {"id":"GROUP/Microsoft.Network/networkSecurityGroups/nsg1","name":"nsg1","type":"microsoft.network/networksecuritygroups",
               "properties":{"subnets":[{"id":"SUBNET"}],"securityRules":[{"name":"ssh","properties":{"priority":100,"access":"Allow","direction":"Inbound",
                 "protocol":"Tcp","sourceAddressPrefix":"*","destinationPortRange":"22","destinationAddressPrefix":"DESTINATION"}}]}}
            ]
            """
            .Replace("RULES", balancerRules)
            .Replace("FRONTEND", frontend)
            .Replace("DESTINATION", destination)
            .Replace("BALANCER", Balancer)
            .Replace("INTERFACE", Interface)
            .Replace("SUBNET", Subnet)
            .Replace("ASG", SecurityGroup)
            .Replace("GROUP", Group);
        return await ScanAsync(resources);
    }

    private static async Task<Snapshot> ScanAsync(string resources)
    {
        FakeAzureReader reader = FakeTenant.Create().Answer("resources | where type in~", resources);
        return await new TenantScanner(reader, new FakeTimeProvider()).ScanAsync(_ => { }, CancellationToken.None);
    }

    private static NetworkExposure FindExposure(Snapshot snapshot, string resourceType)
    {
        TenantGraph graph = new(snapshot);
        return NetworkExposureFinder.Find(graph, graph.GetResources(resourceType).Single());
    }

    [TestMethod]
    public async Task ScanRecordsHowAnInterfaceIsReachedTest()
    {
        Snapshot snapshot = await ScanAsync(PublicFrontend, NatRule, "*");

        CloudNode networkInterface = snapshot.Nodes.Single(node => node.Name == "nic1");
        CollectionAssert.AreEqual(new List<string> { "172.16.0.4" }, networkInterface.GetList(NetworkExposureFinder.PrivateIPsList));
        CollectionAssert.AreEqual(
            new List<string> { CloudIDs.ForAzure(SecurityGroup) },
            networkInterface.GetList(NetworkExposureFinder.SecurityGroupsList)
        );
        CollectionAssert.AreEqual(
            new List<string> { CloudIDs.ForAzure(Balancer) },
            networkInterface.GetList(NetworkExposureFinder.LoadBalancersList)
        );
        Assert.AreEqual("Standard", snapshot.Nodes.Single(node => node.Name == "LB1").GetSetting(SettingNames.Tier));
    }

    [TestMethod]
    [DataRow(PublicFrontend, NatRule, "22")]
    [DataRow(PublicFrontend, PoolRule, "8443")]
    [DataRow(PublicFrontend, EveryPortRule, "*")]
    [DataRow(PublicFrontend, NatRule + "," + PoolRule, "22,8443")]
    [DataRow(PublicFrontend, NatRule + "," + EveryPortRule, "*")]
    [DataRow(PrivateFrontend, NatRule, null)]
    public async Task ScanFollowsPublicLoadBalancersToTheirMachinesTest(string frontend, string rules, string? expectedPorts)
    {
        Snapshot snapshot = await ScanAsync(frontend, rules, "*");

        List<CloudEdge> forwardings = snapshot.Edges
            .Where(edge => edge.Kind == NetworkExposureFinder.ForwardsToKind && edge.To == CloudIDs.ForAzure(Interface))
            .ToList();
        Assert.HasCount(expectedPorts == null ? 0 : 1, forwardings);
        Assert.AreEqual(expectedPorts, forwardings.FirstOrDefault()?.Settings[NetworkExposureFinder.PortsSetting]);
    }

    [TestMethod]
    [DataRow("*", true)]
    [DataRow("172.16.0.0/24", true)]
    [DataRow("172.16.0.4", true)]
    [DataRow("10.0.0.0/8", false)]
    [DataRow("172.16.9.0/24", false)]
    public async Task RedactKeepsWhichMachineARuleIsForTest(string destination, bool isOpen)
    {
        Snapshot snapshot = await ScanAsync(PublicFrontend, NatRule, destination);
        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        NetworkExposure exposure = FindExposure(snapshot, ResourceTypes.VirtualMachine);
        NetworkExposure redactedExposure = FindExposure(redacted, ResourceTypes.VirtualMachine);

        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
        Assert.AreEqual(isOpen, redactedExposure.IsOpenToAnyone);
        Assert.AreEqual(exposure.IsKnown, redactedExposure.IsKnown);
        Assert.DoesNotContain("172.16.", Encoding.UTF8.GetString(SnapshotSerializer.Serialize(redacted)));
    }

    [TestMethod]
    public async Task RedactKeepsSubnetsWithoutRulesConnectedTest()
    {
        string resources = """
            [
              {"id":"GROUP/Microsoft.Compute/virtualMachines/vm1","name":"vm1","type":"microsoft.compute/virtualmachines",
               "properties":{"networkProfile":{"networkInterfaces":[{"id":"INTERFACE"}]}}},
              {"id":"INTERFACE","name":"nic1","type":"microsoft.network/networkinterfaces","properties":{"ipConfigurations":[
                {"properties":{"privateIPAddress":"172.16.0.4","subnet":{"id":"SUBNET"},"publicIPAddress":{"id":"GROUP/Microsoft.Network/publicIPAddresses/pip1"}}}]}},
              {"id":"GROUP/Microsoft.Network/publicIPAddresses/pip1","name":"pip1","type":"microsoft.network/publicipaddresses",
               "sku":{"name":"Basic"},"properties":{"ipAddress":"198.51.100.7"}},
              {"id":"GROUP/Microsoft.Network/virtualNetworks/net1","name":"net1","type":"microsoft.network/virtualnetworks",
               "properties":{"subnets":[{"id":"SUBNET","name":"snet1","properties":{}}]}}
            ]
            """.Replace("INTERFACE", Interface).Replace("SUBNET", Subnet).Replace("GROUP", Group);
        Snapshot snapshot = await ScanAsync(resources);

        Assert.IsTrue(FindExposure(snapshot, ResourceTypes.VirtualMachine).IsOpenToAnyone);
        Assert.IsTrue(
            FindExposure(new SnapshotRedactor().Redact(snapshot), ResourceTypes.VirtualMachine).IsOpenToAnyone
        );
    }

    [TestMethod]
    [DataRow("0.0.0.0/1,128.0.0.0/1")]
    [DataRow("1.0.0.0/8,0.0.0.0/2,64.0.0.0/2")]
    [DataRow("0.0.0.1-255.255.255.255")]
    public async Task RedactNeverClosesAnOpenDoorTest(string ranges)
    {
        string ipRules = string.Join(",", ranges.Split(',').Select(range => $$"""{"action":"Allow","value":"{{range}}"}"""));
        Snapshot snapshot = await ScanAsync(
            $$"""
            [{"id":"{{Group}}/Microsoft.ContainerRegistry/registries/reg1","name":"reg1","type":"microsoft.containerregistry/registries",
              "properties":{"publicNetworkAccess":"Enabled","networkRuleSet":{"defaultAction":"Deny","ipRules":[{{ipRules}}] } } }]
            """
        );

        Assert.IsTrue(FindExposure(snapshot, ResourceTypes.ContainerRegistry).IsOpenToAnyone);
        Assert.IsTrue(
            FindExposure(new SnapshotRedactor().Redact(snapshot), ResourceTypes.ContainerRegistry).IsOpenToAnyone
        );
    }

    [TestMethod]
    public void RedactAddsUpManySmallRangesTest()
    {
        // Every /9 except the last one: each is narrow enough to hide, together they are the internet.
        List<string> ranges = Enumerable.Range(0, 510).Select(index => $"{index / 2}.{index % 2 * 128}.0.0/9").ToList();
        CloudNode vault = new CloudNode("/subscriptions/s/v", NodeTypes.Resource, "v")
            .With(SettingNames.ResourceType, ResourceTypes.KeyVault)
            .With(SettingNames.DefaultAction, "Deny")
            .WithList(SettingNames.AllowedIPRanges, ranges);
        Snapshot snapshot = new(DateTimeOffset.UnixEpoch, "t", "T", [], [vault], []);

        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        Assert.IsTrue(FindExposure(redacted, ResourceTypes.KeyVault).IsOpenToAnyone);
        Assert.DoesNotContain("77.128.0.0/9", redacted.Nodes.Single().GetList(SettingNames.AllowedIPRanges));
    }

    [TestMethod]
    [DataRow(SettingNames.TemplateDeployment, "false", "true", Severity.High)]
    [DataRow(SettingNames.TemplateDeployment, "true", "false", Severity.Low)]
    [DataRow(SettingNames.EntraSignIn, "true", "false", Severity.High)]
    [DataRow(SettingNames.EntraSignIn, "false", "true", Severity.Low)]
    public void CompareRatesSettingsByWhetherTheyGotWeakerTest(string setting, string before, string after, Severity expected)
    {
        List<ScanCoverage> coverage = [new(ScanAreas.Resources, ScanCoverage.Complete, "")];
        List<Snapshot> snapshots = new List<string> { before, after }
            .Select(settingValue => new Snapshot(DateTimeOffset.UnixEpoch, "t", "T", coverage,
                [new CloudNode("/subscriptions/s/thing", NodeTypes.Resource, "thing").With(setting, settingValue)], []))
            .ToList();

        TenantChange change = SnapshotComparer
            .Compare(new TenantGraph(snapshots[0]), new TenantGraph(snapshots[1]))
            .Single();

        Assert.AreEqual(expected, change.Severity);
    }

    [TestMethod]
    [DataRow("Group.ReadWrite.All", Severity.High)]
    [DataRow("RoleManagement.ReadWrite.Directory", Severity.Critical)]
    [DataRow("User.Read.All", Severity.Medium)]
    public void CompareRatesPermissionsByWhatTheyLeadToTest(string permission, Severity expected)
    {
        CloudNode app = new("entra:app1", NodeTypes.App, "deploy");
        CloudNode target = new("graph-permission:p1", NodeTypes.GraphPermission, permission);
        CloudEdge grant = new(app.ID, target.ID, EdgeKinds.GraphPermission, permission);
        List<ScanCoverage> coverage = [new(ScanAreas.Apps, ScanCoverage.Complete, "")];
        Snapshot baseline = new(DateTimeOffset.UnixEpoch, "t", "T", coverage, [app, target], []);
        Snapshot current = new(DateTimeOffset.UnixEpoch, "t", "T", coverage, [app, target], [grant]);

        TenantChange change = SnapshotComparer
            .Compare(new TenantGraph(baseline), new TenantGraph(current))
            .Single();

        Assert.AreEqual(expected, change.Severity);
    }

    [TestMethod]
    [DataRow("""[{"IpAddress":"Any","Priority":2147483647,"Action":"Allow"}]""", "null", "Any address", true)]
    [DataRow("[]", "null", "Any address", true)]
    [DataRow("[]", "\"Deny\"", "Chosen networks", false)]
    [DataRow("""[{"IpAddress":"Any","Priority":2147483647,"Action":"Deny"},{"IpAddress":"203.0.113.0/24, 198.51.100.0/24","Priority":100,"Action":"Allow"}]""", "\"Deny\"", "2 IP ranges", false)]
    [DataRow("""[{"IpAddress":"203.0.113.0/24","Priority":100,"Action":"Allow"}]""", "null", "1 IP range", false)]
    [DataRow("""[{"IpAddress":"203.0.113.0/24","Priority":100,"Action":"Deny"}]""", "\"Allow\"", "Any address", true)]
    [DataRow("""[{"IpAddress":"0.0.0.0/0","Priority":1,"Action":"Allow"},{"IpAddress":"Any","Priority":9,"Action":"Deny"}]""", "null", "Any address", true)]
    [DataRow("""[{"IpAddress":"Any","Priority":1,"Action":"Deny"},{"IpAddress":"Any","Priority":9,"Action":"Allow"}]""", "null", "Chosen networks", false)]
    [DataRow("""[{"IpAddress":"Any","Priority":1,"Action":"Deny","Headers":{"x-azure-fdid":["a"]} },{"IpAddress":"Any","Priority":9,"Action":"Allow"}]""", "null", "Any address", true)]
    [DataRow("""[{"VnetSubnetResourceId":"/x","Priority":1,"Action":"Allow"},{"IpAddress":"Any","Priority":9,"Action":"Deny"}]""", "null", "Chosen networks", false)]
    [DataRow("""[{"IpAddress":"AzureFrontDoor.Backend","Tag":"ServiceTag","Priority":1,"Action":"Allow"}]""", "null", "1 IP range", false)]
    [DataRow("""[{"IpAddress":"AnyVnets","Priority":1,"Action":"Allow"},{"IpAddress":"Any","Priority":9,"Action":"Deny"}]""", "null", "Chosen networks", false)]
    public async Task ScanReadsTheAccessRestrictionsOfAWebAppTest(string rules, string defaultAction, string allowedFrom, bool isOpen)
    {
        FakeAzureReader reader = MakeWebAppReader().Answer("appserviceresources", $$"""
            [{"id":"{{Group}}/Microsoft.Web/sites/App1/config/web","rules":{{rules}},"defaultAction":{{defaultAction}} }]
            """);

        NetworkExposure exposure = FindWebApp(await ScanAsync(reader));

        Assert.IsTrue(exposure.IsKnown);
        Assert.AreEqual(allowedFrom, exposure.AllowedFrom);
        Assert.AreEqual(isOpen, exposure.IsOpenToAnyone);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AWebAppWhoseRestrictionsWereNotReadIsNotCalledOpenTest(bool isRefused)
    {
        FakeAzureReader reader = MakeWebAppReader();
        if (isRefused)
        {
            reader.Fail("appserviceresources", System.Net.HttpStatusCode.Forbidden);
        }

        Snapshot snapshot = await ScanAsync(reader);

        NetworkExposure exposure = FindWebApp(snapshot);
        Assert.IsFalse(exposure.IsKnown);
        Assert.IsFalse(exposure.IsOpenToAnyone);
        ScanCoverage coverage = snapshot.Coverage.Single(coverage => coverage.Area == ScanAreas.Resources);
        Assert.IsFalse(coverage.Covers(exposure.Resource.ID));
        Assert.IsTrue(coverage.Covers(FakeTenant.VaultID));
        Assert.IsTrue(coverage.HasOnlyItemGaps());
    }

    [TestMethod]
    [DataRow("null", "Approved", "sites", false)]
    [DataRow("\"\"", "Approved", "sites", false)]
    [DataRow("\"Enabled\"", "Approved", "sites", true)]
    [DataRow("\"Disabled\"", "Pending", "sites", false)]
    [DataRow("null", "Pending", "sites", true)]
    [DataRow("null", "Rejected", "sites", true)]
    [DataRow("null", "Approved", "sites-staging", true)]
    public async Task APrivateEndpointClosesAWebAppUntilSomeoneOpensItTest(string publicAccess, string linkStatus, string linkedPart, bool isOpen)
    {
        FakeAzureReader reader = FakeTenant.Create()
            .Answer("resources | where type in~", $$"""
                [{"id":"{{Group}}/Microsoft.Web/sites/App1","name":"App1","type":"microsoft.web/sites","properties":{"publicNetworkAccess":"Enabled"} },
                 {"id":"{{Group}}/Microsoft.Network/privateEndpoints/pe1","name":"pe1","type":"microsoft.network/privateendpoints","properties":{"subnet":{"id":"{{Subnet}}"},
                  "privateLinkServiceConnections":[{"properties":{"privateLinkServiceId":"{{Group}}/Microsoft.Web/sites/App1","groupIds":["{{linkedPart}}"],"privateLinkServiceConnectionState":{"status":"{{linkStatus}}"} } }]} }]
                """)
            .Answer("appserviceresources", $$"""
                [{"id":"{{Group}}/Microsoft.Web/sites/App1/config/web","rules":[{"IpAddress":"Any","Priority":2147483647,"Action":"Allow"}],"publicNetworkAccess":{{publicAccess}} }]
                """);

        NetworkExposure exposure = FindWebApp(await ScanAsync(reader));

        Assert.AreEqual(linkStatus == "Approved" && linkedPart == "sites", exposure.HasPrivateLink);
        Assert.IsTrue(exposure.IsKnown);
        Assert.AreEqual(isOpen, exposure.IsPublic);
    }

    private static FakeAzureReader MakeWebAppReader()
    {
        return FakeTenant.Create().Answer("resources | where type in~", $$"""
            [{"id":"{{Group}}/Microsoft.Web/sites/App1","name":"App1","type":"microsoft.web/sites","properties":{"publicNetworkAccess":"Enabled"} }]
            """);
    }

    private static Task<Snapshot> ScanAsync(FakeAzureReader reader)
    {
        return new TenantScanner(reader, new FakeTimeProvider()).ScanAsync(_ => { }, CancellationToken.None);
    }

    private static NetworkExposure FindWebApp(Snapshot snapshot)
    {
        TenantGraph graph = new(snapshot);
        return NetworkExposureFinder.Find(graph, graph.GetResources(ResourceTypes.WebApp).Single());
    }

    [TestMethod]
    [DataRow("10.1.0.0/24", "10.2.0.0/24")]
    [DataRow("10.0.1.4", "10.0.1.0/24")]
    [DataRow("10.0.1.0/25", "10.0.1.0/24")]
    [DataRow("10.0.1.0/24", "10.0.1.4")]
    [DataRow("fd00:1::/64", "fd00:2::/64")]
    public void RedactKeepsWhichDestinationCoversWhichTest(string denied, string allowed)
    {
        Snapshot snapshot = new(DateTimeOffset.UnixEpoch, "t", "T", [],
        [
            new CloudNode("/subscriptions/s/nic", NodeTypes.Resource, "nic")
                .WithList(NetworkExposureFinder.PrivateIPsList, ["10.0.1.4"]),
            new CloudNode("/subscriptions/s/nsg", NodeTypes.Resource, "nsg").WithList(SettingNames.InboundRules,
            [
                new InboundRule(100, false, "*", ["*"], ["22"], "deny", [denied]).ToText(),
                new InboundRule(200, true, "tcp", ["*"], ["22"], "allow", [allowed]).ToText(),
            ]),
        ], []);

        Snapshot redacted = new SnapshotRedactor().Redact(snapshot);

        Assert.AreEqual(
            NetworkExposureFinder.IsOpenToAnyone(snapshot.Nodes[1], 22),
            NetworkExposureFinder.IsOpenToAnyone(redacted.Nodes[1], 22)
        );
        Assert.DoesNotContain("10.1.0", Encoding.UTF8.GetString(SnapshotSerializer.Serialize(redacted)));
    }

    [TestMethod]
    [DataRow("192.0.2.4", false)]
    [DataRow("2001:db8:1::4", true)]
    public void RedactKeepsTheFamilyOfAPublicAddressTest(string publicIP, bool isIPv6)
    {
        Snapshot snapshot = new(DateTimeOffset.UnixEpoch, "t", "T", [],
            [new CloudNode("/subscriptions/s/pip", NodeTypes.Resource, "pip").With(SettingNames.PublicIPAddress, publicIP)], []);

        string redactedIP = new SnapshotRedactor().Redact(snapshot).Nodes.Single().GetSetting(SettingNames.PublicIPAddress)!;

        Assert.AreNotEqual(publicIP, redactedIP);
        Assert.AreEqual(isIPv6, AddressRange.Parse(redactedIP).Single().IsIPv6);
    }
}
