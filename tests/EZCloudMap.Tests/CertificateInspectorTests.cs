using System.Text;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;

namespace EZCloudMap.Tests;

[TestClass]
public class CertificateInspectorTests
{
    private static readonly SampleTenant Sample = new();
    private static readonly SampleCertificates Certificates = new(new DateTimeOffset(2026, 9, 19, 0, 0, 0, TimeSpan.Zero));

    // ecdsa-with-SHA384 is 1.2.840.10045.4.3.3. Another last number is an algorithm nobody knows.
    private static readonly byte[] SignatureAlgorithm = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

    private static string MakeWithUnknownAlgorithm()
    {
        byte[] certificate = Convert.FromBase64String(Certificates.MakeSelfSigned("odd-one"));
        for (int index = 0; index <= certificate.Length - SignatureAlgorithm.Length; index++)
        {
            if (certificate.AsSpan(index, SignatureAlgorithm.Length).SequenceEqual(SignatureAlgorithm))
            {
                certificate[index + SignatureAlgorithm.Length - 1] = 0x63;
            }
        }
        return Convert.ToBase64String(certificate);
    }

    private static List<string> MakeBrokenCertificates()
    {
        byte[] good = Convert.FromBase64String(Certificates.MakeSelfSigned("broken"));
        List<string> broken = [MakeWithUnknownAlgorithm(), "", "not base64!", Convert.ToBase64String(Encoding.UTF8.GetBytes("-----BEGIN CERTIFICATE-----"))];
        for (int index = 0; index < good.Length; index++)
        {
            byte[] changed = [.. good];
            changed[index] ^= 0xFF;
            broken.Add(Convert.ToBase64String(changed));
            broken.Add(Convert.ToBase64String(good[..index]));
        }
        return broken;
    }

    [TestMethod]
    public void InspectNeverThrowsTest()
    {
        CertificateInspector inspector = new([Certificates.TrustedCA]);

        foreach (string certificate in MakeBrokenCertificates())
        {
            CloudNode credential = new CloudNode("credential:x:1", NodeTypes.Credential, "x")
                .With(SettingNames.Certificate, certificate);
            CertificateOrigin origin = inspector.Inspect(credential).Origin;
            CertificateInspector.GetKeyFingerprint(credential);
            Assert.AreNotEqual(CertificateOrigin.TrustedCA, origin);
        }
    }

    [TestMethod]
    public void InspectCallsAnUnknownAlgorithmUnreadableTest()
    {
        CertificateDetails details = new CertificateInspector([]).Inspect(MakeWithUnknownAlgorithm());

        Assert.AreEqual(CertificateOrigin.Unreadable, details.Origin);
        Assert.AreEqual("odd-one", details.Subject);
    }

    [TestMethod]
    public void InspectStillTellsTheOthersApartTest()
    {
        CertificateInspector inspector = new([Certificates.TrustedCA]);

        Assert.AreEqual(CertificateOrigin.TrustedCA, inspector.Inspect(Certificates.MakeFromTrustedCA("a")).Origin);
        Assert.AreEqual(CertificateOrigin.SelfSigned, inspector.Inspect(Certificates.MakeSelfSigned("b")).Origin);
        Assert.AreEqual(
            CertificateOrigin.UnknownCA,
            inspector.Inspect(Certificates.MakeFromUnknownCA("c", "CN=Fabrikam Issuing CA 2")).Origin
        );
    }

    [TestMethod]
    public void OneUnreadableCertificateDoesNotBreakTheReportTest()
    {
        List<CloudNode> nodes = Sample.Current.Nodes
            .Select(node => node.Name == "hr-connector" && node.Type == NodeTypes.Credential
                ? new CloudNode(node.ID, node.Type, node.Name)
                    .With(SettingNames.CredentialType, CredentialTypes.Certificate)
                    .With(SettingNames.ExpiresOn, "2027-09-19")
                    .With(SettingNames.Certificate, MakeWithUnknownAlgorithm())
                : node)
            .ToList();
        Snapshot snapshot = new(
            Sample.Current.Schema, Sample.Current.ScannedAt, Sample.Current.TenantID, Sample.Current.TenantName, false,
            Sample.Current.Coverage, nodes, Sample.Current.Edges
        );

        TenantReport report = new(snapshot, null, Sample.TrustedCAs);

        AppCredential unreadable = report.Credentials.Single(credential => credential.App.Name == "hr-connector");
        Assert.AreEqual("Certificate not readable", unreadable.Verdict);
        Assert.AreEqual("Issued by your CA", report.Credentials.Single(credential => credential.App.Name == "billing-sync").Verdict);
    }
}
