using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Services;
using EZCloudMap.Core.Threats;

namespace EZCloudMap.Tests;

[TestClass]
public class ThreatModelCertificateTests
{
    private static readonly SampleTenant Sample = new();
    private static readonly SampleCertificates Certificates = new(new DateTimeOffset(2026, 9, 19, 0, 0, 0, TimeSpan.Zero));
    private static readonly string WebGroup = Sample.Current.Nodes.Single(node => node.Name == "rg-web").ID;
    private static readonly string SharedGroup = Sample.Current.Nodes.Single(node => node.Name == "rg-shared").ID;

    // Each test adds its own apps to the sample tenant.
    private readonly List<CloudNode> _nodes = [.. Sample.Current.Nodes];
    private readonly List<CloudEdge> _edges = [.. Sample.Current.Edges];

    private void AddApp(string name, string scopeID)
    {
        _nodes.Add(new CloudNode(CloudIDs.ForEntra(name), NodeTypes.App, name));
        _edges.Add(
            new CloudEdge(CloudIDs.ForEntra(name), scopeID, EdgeKinds.Role, "Owner", CloudEdge.ActiveState, null)
                .With(SettingNames.RoleDefinitionID, "role:owner")
        );
    }

    private void AddCertificate(string appName, string certificate, string expiresOn, string startsOn = "2026-09-19")
    {
        AddCredential(
            appName,
            credential => credential
                .With(SettingNames.CredentialType, CredentialTypes.Certificate)
                .With(SettingNames.Certificate, certificate)
                .With(SettingNames.StartsOn, startsOn)
                .With(SettingNames.ExpiresOn, expiresOn)
        );
    }

    private void AddCredential(string appName, Action<CloudNode> addSettings)
    {
        string credentialID = CloudIDs.ForCredential(appName, _nodes.Count.ToString());
        CloudNode credential = new(credentialID, NodeTypes.Credential, appName);
        addSettings(credential);
        _nodes.Add(credential);
        _edges.Add(new CloudEdge(credentialID, CloudIDs.ForEntra(appName), EdgeKinds.Credential, "signs in"));
    }

    private Snapshot MakeSnapshot()
    {
        return new Snapshot(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            Sample.Current.Coverage, _nodes, _edges
        );
    }

    private ThreatModel Build(string scopeName)
    {
        return Build(MakeSnapshot(), scopeName);
    }

    private static ThreatModel Build(Snapshot snapshot, string scopeName)
    {
        TenantReport report = new(snapshot, null, [Certificates.TrustedCA]);
        return report.ThreatModels.Build(report.ThreatModels.GetScopes().Single(scope => scope.Name == scopeName));
    }

    private static List<ThreatElement> GetCertificates(ThreatModel model)
    {
        return model.Elements.Where(element => element.Kind == ElementKind.Certificate).ToList();
    }

    private static List<string> GetAppsSignedInBy(ThreatModel model, ThreatElement certificate)
    {
        return model.Flows
            .Where(flow => flow.FromKey == certificate.Key && flow.Label == "signs in as")
            .Select(flow => model.GetElement(flow.ToKey).Name)
            .Order()
            .ToList();
    }

    private static List<string> GetProvenTitles(ThreatModel model, string subjectKey)
    {
        return model.Threats
            .Where(threat => threat.SubjectKey == subjectKey && !threat.IsQuestion)
            .Select(threat => threat.Title)
            .ToList();
    }

    [TestMethod]
    public void EachCertificateOfAnAppIsItsOwnBoxTest()
    {
        AddApp("two-keys", WebGroup);
        AddCertificate("two-keys", Certificates.MakeSelfSigned("first"), "2027-06-01");
        AddCertificate("two-keys", Certificates.MakeFromUnknownCA("second", "CN=Somebody"), "2027-07-01");

        ThreatModel model = Build("rg-web");

        ThreatElement first = GetCertificates(model).Single(certificate => certificate.Name == "first");
        ThreatElement second = GetCertificates(model).Single(certificate => certificate.Name == "second");
        Assert.AreEqual("Certificate, Self-signed, expires 1 Jun 2027", first.Description);
        Assert.AreEqual("Certificate, CA not recognised, expires 1 Jul 2027", second.Description);
        CollectionAssert.AreEqual(new List<string> { "two-keys" }, GetAppsSignedInBy(model, first));
        CollectionAssert.AreEqual(new List<string> { "two-keys" }, GetAppsSignedInBy(model, second));
        CollectionAssert.AreEqual(new List<string> { "The certificate first is self-signed" }, GetProvenTitles(model, first.Key));
        CollectionAssert.AreEqual(
            new List<string> { "The certificate second comes from a CA you haven’t listed" },
            GetProvenTitles(model, second.Key)
        );
        Assert.IsFalse(GetProvenTitles(model, CloudIDs.ForEntra("two-keys")).Any(title => title.Contains("certificate")));
    }

    [TestMethod]
    public void TheAppsBoundaryIsRightOfTheCertificatesTest()
    {
        ThreatModel model = Build("rg-web");

        TrustBoundary certificates = model.Boundaries.Single(boundary => boundary.Name == "App certificates");
        foreach (TrustBoundary other in model.Boundaries.Where(boundary => boundary != certificates))
        {
            Assert.IsGreaterThan(certificates.Left + certificates.Width, other.Left);
        }
    }

    [TestMethod]
    public void ASharedCertificateIsOneBoxInEveryScopeItReachesTest()
    {
        string shared = Certificates.MakeSelfSigned("shared-one");
        AddApp("web-job", WebGroup);
        AddApp("web-job-2", WebGroup);
        AddApp("shared-job", SharedGroup);
        new List<string> { "web-job", "web-job-2", "shared-job" }
            .ForEach(appName => AddCertificate(appName, shared, "2027-06-01"));

        foreach (string scopeName in new List<string> { "rg-web", "rg-shared" })
        {
            ThreatModel model = Build(scopeName);
            ThreatElement certificate = GetCertificates(model).Single(certificate => certificate.Name == "shared-one");
            Assert.AreEqual("Certificate, Self-signed, shared by 3 apps, expires 1 Jun 2027", certificate.Description);
            CollectionAssert.AreEquivalent(
                new List<string> { "3 apps share the certificate shared-one", "The certificate shared-one is self-signed" },
                GetProvenTitles(model, certificate.Key)
            );
            CollectionAssert.AreEqual(
                scopeName == "rg-web" ? new List<string> { "web-job", "web-job-2" } : ["shared-job"],
                GetAppsSignedInBy(model, certificate)
            );
        }
        Assert.DoesNotContain("3 apps share the certificate shared-one", Build("rg-payments").Threats.Select(threat => threat.Title).ToList());
    }

    [TestMethod]
    public void NoThreatIsListedTwiceTest()
    {
        string shared = Certificates.MakeSelfSigned("shared-one");
        AddApp("web-job", WebGroup);
        AddApp("web-job-2", WebGroup);
        AddCertificate("web-job", shared, "2029-06-01");
        AddCertificate("web-job-2", shared, "2029-06-01");

        List<string> titles = Build("rg-web").Threats.Select(threat => threat.Title).ToList();

        CollectionAssert.AllItemsAreUnique(titles);
        Assert.Contains("The certificate shared-one lasts more than a year", titles);
        Assert.IsFalse(titles.Any(title => title.Contains("has a credential that lasts more than a year")));
    }

    [TestMethod]
    public void AnExpiredCertificateIsNotDrawnTest()
    {
        AddApp("old-job", WebGroup);
        AddCertificate("old-job", Certificates.MakeSelfSigned("expired-one"), "2026-12-01");

        ThreatModel model = Build("rg-web");

        Assert.IsTrue(model.Elements.Any(element => element.Name == "old-job"));
        Assert.DoesNotContain("expired-one", GetCertificates(model).Select(certificate => certificate.Name).ToList());
    }

    [TestMethod]
    public void ACertificateThatExpiresSoonSaysSoTest()
    {
        AddApp("late-job", WebGroup);
        AddCertificate("late-job", Certificates.MakeFromTrustedCA("late-one"), "2027-01-10");
        AddApp("ready-job", WebGroup);
        AddCertificate("ready-job", Certificates.MakeFromTrustedCA("ready-one"), "2027-01-10");
        AddCertificate("ready-job", Certificates.MakeFromTrustedCA("next-one"), "2027-12-10", "2026-12-20");

        ThreatModel model = Build("rg-web");

        CollectionAssert.AreEqual(
            new List<string> { "The certificate late-one expires on 10 Jan 2027, and the scan found nothing newer" },
            GetProvenTitles(model, GetCertificates(model).Single(certificate => certificate.Name == "late-one").Key)
        );
        Assert.IsEmpty(GetProvenTitles(model, GetCertificates(model).Single(certificate => certificate.Name == "ready-one").Key));
    }

    [TestMethod]
    public void ClientSecretsStayWithTheAppTest()
    {
        AddApp("mixed-job", WebGroup);
        AddCertificate("mixed-job", Certificates.MakeFromTrustedCA("mixed-one"), "2027-06-01");
        AddCredential(
            "mixed-job",
            secret => secret
                .With(SettingNames.CredentialType, CredentialTypes.Secret)
                .With(SettingNames.StartsOn, "2026-01-01")
                .With(SettingNames.ExpiresOn, "2029-01-01")
        );

        ThreatModel model = Build("rg-web");

        List<string> appThreats = GetProvenTitles(model, CloudIDs.ForEntra("mixed-job"));
        Assert.Contains("mixed-job signs in with a client secret", appThreats);
        Assert.Contains("mixed-job has a client secret that lasts more than a year", appThreats);
        Assert.HasCount(1, GetCertificates(model).Where(certificate => certificate.Name == "mixed-one").ToList());
        Assert.IsTrue(model.Threats.Any(threat => threat.Title == "Who can get hold of the credentials of mixed-job?"));
    }

    [TestMethod]
    public void EveryCertificateGetsItsQuestionsTest()
    {
        ThreatModel model = Build("rg-web");

        ThreatElement certificate = GetCertificates(model).Single();
        List<string> questions = model.Threats
            .Where(threat => threat.SubjectKey == certificate.Key && threat.IsQuestion)
            .Select(threat => threat.Title)
            .ToList();
        CollectionAssert.AreEquivalent(
            new List<string>
            {
                "Where is the private key of the certificate backup-runner kept, and who can read it?",
                "How would you replace the certificate backup-runner if its key leaked?",
            },
            questions
        );
        Assert.IsFalse(model.Threats.Any(threat => threat.Title == "Who can get hold of the credentials of archive-job?"));
    }

    [TestMethod]
    public void OnlyTheRiskiestCertificatesAreDrawnTest()
    {
        ThreatModel before = Build("rg-web");
        AddApp("busy-job", WebGroup);
        for (int number = 1; number <= 14; number++)
        {
            AddCertificate("busy-job", Certificates.MakeFromTrustedCA($"fine{number}"), "2027-06-01");
        }
        AddCertificate("busy-job", Certificates.MakeSelfSigned("zz-risky"), "2027-06-01");

        ThreatModel model = Build("rg-web");

        List<string> names = GetCertificates(model).Select(certificate => certificate.Name).ToList();
        Assert.HasCount(10, names);
        Assert.Contains("zz-risky", names);
        Assert.Contains("backup-runner", names);
        Assert.AreEqual(before.HiddenCount + 6, model.HiddenCount);
    }

    [TestMethod]
    public void EveryFileShowsTheCertificateTest()
    {
        ThreatModel model = Build("rg-web");

        string markdown = ThreatModelMarkdown.Write(model);
        using JsonDocument dragon = JsonDocument.Parse(ThreatDragonFile.Write(model));

        Assert.Contains("{{\"backup-runner<br/>Certificate", markdown);
        Assert.Contains("## App certificates", markdown);
        JsonElement box = dragon.RootElement.GetProperty("detail").GetProperty("diagrams")[0].GetProperty("cells")
            .EnumerateArray()
            .Single(cell => cell.GetProperty("data").TryGetProperty("name", out JsonElement name) && name.GetString() == "backup-runner");
        Assert.AreEqual("actor", box.GetProperty("shape").GetString());
        Assert.AreEqual("tm.Actor", box.GetProperty("data").GetProperty("type").GetString());
        Assert.Contains("shared by 2 apps", box.GetProperty("data").GetProperty("description").GetString()!);
        Assert.AreEqual(4, box.GetProperty("data").GetProperty("threats").GetArrayLength());
    }

    [TestMethod]
    public void ARedactedSnapshotShowsTheSameWithoutNamesTest()
    {
        ThreatModel open = Build("prod-web");
        TenantReport redactedReport = new(new SnapshotRedactor().Redact(MakeSnapshot()), null, []);

        ThreatModel redacted = redactedReport.ThreatModels.GetScopes()
            .Select(redactedReport.ThreatModels.Build)
            .First(model => GetCertificates(model).Count > 0);

        ThreatElement openBox = GetCertificates(open).Single();
        ThreatElement redactedBox = GetCertificates(redacted).Single();
        Assert.AreEqual(openBox.Description, redactedBox.Description);
        Assert.HasCount(GetProvenTitles(open, openBox.Key).Count, GetProvenTitles(redacted, redactedBox.Key));
        string everything = ThreatModelMarkdown.Write(redacted) + ThreatDragonFile.Write(redacted);
        Assert.DoesNotContain("backup-runner", everything);
        Assert.DoesNotContain("archive-job", everything);
        Assert.DoesNotContain(openBox.Key.Split(':')[1], everything);
    }
}
