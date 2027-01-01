using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Services;
using EZCloudMap.Core.Threats;

namespace EZCloudMap.Tests;

[TestClass]
public class SharedCertificateTests
{
    private static readonly SampleTenant Sample = new();
    private static readonly TenantReport Report = new(Sample.Current, null, Sample.TrustedCAs);
    private static readonly DateTimeOffset ScannedAt = new(2026, 10, 1, 0, 0, 0, TimeSpan.Zero);

    private static readonly string CertificateOne = new SampleCertificates(ScannedAt).MakeSelfSigned("one");

    private static SnapshotBuilder StartTenant(params string[] appNames)
    {
        SnapshotBuilder builder = new();
        builder.AddCoverage(new ScanCoverage(ScanAreas.Apps, ScanCoverage.Complete, ""));
        foreach (string appName in appNames)
        {
            builder.AddNode(new CloudNode(CloudIDs.ForEntra(appName), NodeTypes.App, appName));
        }
        return builder;
    }

    private static void AddCertificate(SnapshotBuilder builder, string appName, string holder, string certificate, string expiresOn = "2027-10-01")
    {
        CloudNode credential = new CloudNode(CloudIDs.ForCredential(holder, "1"), NodeTypes.Credential, holder)
            .With(SettingNames.CredentialType, CredentialTypes.Certificate)
            .With(SettingNames.Certificate, certificate)
            .With(SettingNames.ExpiresOn, expiresOn);
        builder.AddNode(credential);
        builder.AddEdge(new CloudEdge(credential.ID, CloudIDs.ForEntra(appName), EdgeKinds.Credential, "signs in"));
    }

    private static TenantGraph Finish(SnapshotBuilder builder)
    {
        return new TenantGraph(builder.Build(ScannedAt));
    }

    [TestMethod]
    public void FindAllFindsAppsWithTheSameCertificateTest()
    {
        SharedCertificate certificate = Report.Graph.SharedCertificates.Single();

        CollectionAssert.AreEqual(
            new List<string> { "archive-job", "backup-runner" },
            certificate.Apps.Select(app => app.Name).ToList()
        );
        Assert.AreEqual("backup-runner", certificate.Name);
    }

    [TestMethod]
    public void FindAllCountsARegistrationAndItsServicePrincipalOnceTest()
    {
        SnapshotBuilder builder = StartTenant("one");
        AddCertificate(builder, "one", "registration", CertificateOne);
        AddCertificate(builder, "one", "service-principal", CertificateOne);

        Assert.IsEmpty(Finish(builder).SharedCertificates);
    }

    [TestMethod]
    public void FindAllIgnoresExpiredAndDifferentCertificatesTest()
    {
        SnapshotBuilder builder = StartTenant("one", "two", "three");
        AddCertificate(builder, "one", "one", CertificateOne);
        AddCertificate(builder, "two", "two", CertificateOne, "2026-09-01");
        AddCertificate(builder, "three", "three", new SampleCertificates(ScannedAt).MakeSelfSigned("one"));

        Assert.IsEmpty(Finish(builder).SharedCertificates);
    }

    [TestMethod]
    public void FindAllRecognisesARenewedCertificateWithTheSameKeyTest()
    {
        List<string> sameKey = new SampleCertificates(ScannedAt).MakePairWithOneKey("first", "second");
        SnapshotBuilder builder = StartTenant("one", "two");
        AddCertificate(builder, "one", "one", sameKey[0]);
        AddCertificate(builder, "two", "two", sameKey[1]);

        Assert.AreNotEqual(sameKey[0], sameKey[1]);
        Assert.HasCount(2, Finish(builder).SharedCertificates.Single().Apps);
    }

    [TestMethod]
    public void MapShowsEveryAppTheCertificateOpensTest()
    {
        SharedCertificate certificate = Report.Graph.SharedCertificates.Single();

        AccessMap reach = Report.Maps.BuildReachOf(certificate.ID);
        AccessMap routes = Report.Maps.BuildRoutesTo(certificate.Apps[0].ID);

        List<string> opened = reach.Links.Where(link => link.FromKey == certificate.ID).Select(link => link.ToKey).ToList();
        CollectionAssert.AreEquivalent(certificate.Apps.Select(app => app.ID).ToList(), opened);
        Assert.Contains("shared by 2 apps", routes.Boxes.Single(box => box.Key == certificate.ID).Subtitle);
        Assert.IsFalse(routes.Boxes.Any(box => box.Subtitle == "whoever has it signs in"), "It must not be drawn twice.");
    }

    [TestMethod]
    public void RunReportsASharedCertificateOnceTest()
    {
        Finding finding = Report.Findings.Single(finding => finding.Key.StartsWith("app-shared-certificate:"));

        Assert.AreEqual("2 apps share the certificate backup-runner", finding.Title);
        Assert.AreEqual(Severity.High, finding.Severity);
    }

    [TestMethod]
    public void RunCallsItCriticalWhenItOpensTheTenantTest()
    {
        SnapshotBuilder builder = StartTenant("one", "two");
        AddCertificate(builder, "one", "one", CertificateOne);
        AddCertificate(builder, "two", "two", CertificateOne);
        string permissionID = CloudIDs.ForGraphPermission("RoleManagement.ReadWrite.Directory");
        builder.AddNode(new CloudNode(permissionID, NodeTypes.GraphPermission, "RoleManagement.ReadWrite.Directory"));
        builder.AddEdge(new CloudEdge(CloudIDs.ForEntra("two"), permissionID, EdgeKinds.GraphPermission, "granted"));

        TenantReport report = new(builder.Build(ScannedAt), null, []);

        Finding finding = report.Findings.Single(finding => finding.Key.StartsWith("app-shared-certificate:"));
        Assert.AreEqual(Severity.Critical, finding.Severity);
    }

    [TestMethod]
    public void CompareAlertsWhenAnAppGetsACertificateInUseTest()
    {
        List<TenantChange> changes = SnapshotComparer.Compare(new TenantGraph(Sample.Baseline), Report.Graph);

        TenantChange change = changes.Single(change => change.NodeID == CloudIDs.ForEntra("archive-job"));
        Assert.AreEqual("archive-job got a certificate that backup-runner also signs in with", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
    }

    [TestMethod]
    public void RedactKeepsCertificatesConnectedTest()
    {
        TenantReport redacted = new(new SnapshotRedactor().Redact(Sample.Current), null, []);

        Assert.HasCount(2, redacted.Graph.SharedCertificates.Single().Apps);
        string fingerprint = Report.Graph.SharedCertificates.Single().ID.Split(':')[1];
        Assert.IsFalse(redacted.Graph.SharedCertificates.Single().ID.Contains(fingerprint));
    }

    [TestMethod]
    public void ThreatModelMentionsTheSharedCertificateTest()
    {
        CloudNode scope = Report.ThreatModels.GetScopes().Single(scope => scope.Name == "rg-web");

        ThreatModel model = Report.ThreatModels.Build(scope);

        Threat threat = model.Threats.Single(threat => threat.Title == "2 apps share the certificate backup-runner");
        Assert.AreEqual(ThreatCategory.Spoofing, threat.Category);
        Assert.AreEqual(Report.Graph.SharedCertificates.Single().ID, threat.SubjectKey);
    }
}
