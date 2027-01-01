using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;

namespace EZCloudMap.Tests;

[TestClass]
public class AnalysisTests
{
    private static readonly SampleTenant Sample = new();
    private static readonly TenantReport Report = new(Sample.Current, Sample.Baseline, Sample.TrustedCAs);

    private static string GetID(string name)
    {
        return Report.Snapshot.Nodes.First(node => node.Name == name && node.Type != NodeTypes.Credential).ID;
    }

    [TestMethod]
    public void FindShortestWayInGoesThroughTheOpenMachineTest()
    {
        List<string> path = Report.Maps.FindShortestWayIn().Select(box => box.Title).ToList();

        CollectionAssert.AreEqual(
            new List<string> { "Internet", "vm-jump-01", "id-jump", "Contributor", "kv-payments" },
            path
        );
    }

    [TestMethod]
    public void FindShortestWayInIsEmptyWhenNoPortIsOpenTest()
    {
        List<MapBox> path = new AccessMapBuilder(new TenantGraph(Sample.Baseline)).FindShortestWayIn();

        Assert.IsEmpty(path);
    }

    [TestMethod]
    public void MapsOnlyDrawArrowsForwardTest()
    {
        List<AccessMap> maps =
        [
            Report.Maps.BuildReachOf(CloudIDs.Internet),
            Report.Maps.BuildReachOf(GetID("svc-deploy-legacy")),
            Report.Maps.BuildRoutesTo(GetID("kv-payments")),
            Report.Maps.BuildRoutesTo(CloudIDs.EveryApp),
        ];

        foreach (AccessMap map in maps)
        {
            Dictionary<string, MapBox> boxes = map.Boxes.ToDictionary(box => box.Key);
            Assert.IsNotEmpty(map.Links);
            Assert.IsTrue(map.Links.All(link => boxes[link.FromKey].Column < boxes[link.ToKey].Column));
            Assert.AreEqual(map.Boxes.Count, map.Boxes.DistinctBy(box => $"{box.Column},{box.Row}").Count());
        }
    }

    [TestMethod]
    public void BuildRoutesToListsEveryoneWithAccessTest()
    {
        AccessMap map = Report.Maps.BuildRoutesTo(GetID("kv-payments"));

        List<string> titles = map.Boxes.Select(box => box.Title).ToList();
        CollectionAssert.IsSubsetOf(
            new List<string> { "sam@contoso-consulting.example", "Vendors", "Platform Engineers", "1 client secret", "Internet" },
            titles
        );
        Assert.IsFalse(titles.Contains("Reader"), "View-only roles must stay out of the map.");
    }

    [TestMethod]
    public void BuildReachOfAnIsolatedAppSaysSoTest()
    {
        AccessMap map = Report.Maps.BuildReachOf(GetID("billing-sync"));

        Assert.AreEqual("billing-sync can't reach anything we scanned.", map.Summary);
    }

    [TestMethod]
    [DataRow("*", true)]
    [DataRow("microsoft.authorization/*", true)]
    [DataRow("microsoft.authorization/roleassignments/read", false)]
    [DataRow("*/read", false)]
    public void AllowsActionMatchesWildcardsTest(string pattern, bool expected)
    {
        CloudNode role = new CloudNode("role:x", NodeTypes.RoleDefinition, "x").WithList(SettingNames.Actions, [pattern]);

        Assert.AreEqual(expected, RolePower.AllowsAction(role, RolePower.AssignRoles));
    }

    [TestMethod]
    public void GetRolePowerDependsOnHowTheVaultWorksTest()
    {
        CloudNode contributor = Sample.Current.Nodes.Single(node => node.ID == "role:contributor");
        CloudNode policyVault = Sample.Current.Nodes.Single(node => node.Name == "kv-payments");
        CloudNode roleVault = Sample.Current.Nodes.Single(node => node.Name == "kv-shared");

        Assert.AreEqual(AccessLevel.TakeOver, RolePower.Get(contributor, policyVault).Level);
        // Contributor can have a deployment fetch the secrets.
        Assert.AreEqual(AccessLevel.ReadData, RolePower.Get(contributor, roleVault).Level);
    }

    [TestMethod]
    [DataRow("billing-sync", CertificateOrigin.TrustedCA)]
    [DataRow("hr-connector", CertificateOrigin.SelfSigned)]
    [DataRow("intune-bridge", CertificateOrigin.UnknownCA)]
    public void InspectSaysWhoIssuedTheCertificateTest(string appName, CertificateOrigin expected)
    {
        AppCredential credential = Report.Credentials.Single(credential => credential.App.Name == appName);

        Assert.AreEqual(expected, credential.Certificate!.Origin);
    }

    [TestMethod]
    public void InspectDoesNotTrustAMatchingIssuerNameTest()
    {
        SampleCertificates certificates = new(Sample.Current.ScannedAt);
        string forged = certificates.MakeFromUnknownCA("evil", "CN=Fabrikam Issuing CA 2");
        CertificateInspector inspector = new([certificates.TrustedCA]);

        Assert.AreEqual(CertificateOrigin.UnknownCA, inspector.Inspect(forged).Origin);
        Assert.AreEqual(CertificateOrigin.TrustedCA, inspector.Inspect(certificates.MakeFromTrustedCA("good")).Origin);
        Assert.AreEqual(CertificateOrigin.Unreadable, inspector.Inspect("not a certificate").Origin);
        Assert.AreEqual(CertificateOrigin.Unreadable, inspector.Inspect((string?)null).Origin);
    }

    [TestMethod]
    public void IsCACertificateRefusesOrdinaryCertificatesTest()
    {
        SampleCertificates certificates = new(Sample.Current.ScannedAt);

        Assert.IsTrue(CertificateInspector.IsCACertificate(certificates.TrustedCA));
        Assert.IsFalse(CertificateInspector.IsCACertificate(Convert.FromBase64String(certificates.MakeSelfSigned("app"))));
        Assert.IsFalse(CertificateInspector.IsCACertificate([1, 2, 3]));
    }

    [TestMethod]
    public void RunFindsTheProblemsInTheSampleTest()
    {
        List<string> titles = Report.Findings.Select(finding => finding.Title).ToList();

        Assert.AreEqual("The internet can reach kv-payments in 4 steps", titles[0]);
        CollectionAssert.IsSubsetOf(
            new List<string>
            {
                "vm-jump-01 accepts sign-ins from the whole internet", "svc-deploy-legacy can take over the tenant",
                "hr-connector uses a self-signed certificate", "The policy “No public IP addresses” is not enforced",
            },
            titles
        );
        CollectionAssert.AllItemsAreUnique(Report.Findings.Select(finding => finding.Key).ToList());
    }

    [TestMethod]
    [DataRow("22", true)]
    [DataRow("20-25", true)]
    [DataRow("*", true)]
    [DataRow("23-100", false)]
    [DataRow("443", false)]
    public void CoversTcpPortReadsRangesTest(string range, bool expected)
    {
        InboundRule rule = new(100, true, "tcp", ["*"], [range], "rule");

        Assert.AreEqual(expected, rule.CoversTcpPort(22));
        Assert.IsFalse(new InboundRule(100, true, "udp", ["*"], [range], "rule").CoversTcpPort(22));
    }

    [TestMethod]
    public void InboundRuleSurvivesBeingStoredTest()
    {
        InboundRule rule = new(200, false, "tcp", ["10.0.0.0/8", "Internet"], ["22", "3389"], "a|b");

        InboundRule stored = InboundRule.FromText(rule.ToText())!;

        Assert.AreEqual(200, stored.Priority);
        Assert.IsFalse(stored.IsAllow);
        Assert.IsTrue(stored.IsFromAnywhere);
        CollectionAssert.AreEqual(rule.Ports, stored.Ports);
        Assert.IsNull(InboundRule.FromText("broken"));
    }
}
