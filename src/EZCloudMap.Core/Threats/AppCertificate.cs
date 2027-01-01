using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Threats;

/// One private key that apps sign in with, whoever the app registrations belong to. A renewed
/// certificate that kept its key is still the same key, so it stays one box.
public class AppCertificate
{
    public string Key { get; }
    public string Name { get; }
    public List<CloudNode> Apps { get; }
    public List<AppCredential> Credentials { get; }

    private AppCertificate(string key, List<AppCredential> credentials)
    {
        Key = key;
        // The newest first, because that one decides when the key stops working.
        Credentials = credentials
            .OrderByDescending(credential => credential.ExpiresOn ?? DateTimeOffset.MaxValue)
            .ToList();
        Apps = credentials
            .Select(credential => credential.App)
            .DistinctBy(app => app.ID)
            .OrderBy(app => app.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        CertificateDetails? certificate = Credentials[0].Certificate;
        bool hasOwnName =
            !string.IsNullOrEmpty(certificate?.Subject)
            && Credentials[0].Credential.GetSetting(SettingNames.RedactedOrigin) == null;
        Name = hasOwnName ? certificate!.Subject : $"Certificate of {Apps[0].Name}";
    }

    public static List<AppCertificate> FindAll(List<AppCredential> credentials)
    {
        return credentials
            .Where(credential =>
                credential.CredentialType == CredentialTypes.Certificate && !credential.IsExpired
            )
            .GroupBy(credential => GetKey(credential.Credential))
            .Select(sameKey => new AppCertificate(sameKey.Key, sameKey.ToList()))
            .ToList();
    }

    public bool IsUsedBy(string appID)
    {
        return Apps.Any(app => app.ID == appID);
    }

    /// Short enough for the box in the picture.
    public List<string> DescribeShortly()
    {
        string issuer = Credentials[0].Verdict;
        DateTimeOffset? expiresOn = Credentials[0].ExpiresOn;
        List<string> lines = [Apps.Count > 1 ? $"{issuer}, {Apps.Count} apps" : issuer];
        if (expiresOn != null)
        {
            lines.Add($"Expires {expiresOn:d MMM yyyy}");
        }
        return lines;
    }

    public string Describe()
    {
        DateTimeOffset? expiresOn = Credentials[0].ExpiresOn;
        List<string> parts = ["Certificate", Credentials[0].Verdict];
        if (Apps.Count > 1)
        {
            parts.Add($"shared by {Apps.Count} apps");
        }
        if (expiresOn != null)
        {
            parts.Add($"expires {expiresOn:d MMM yyyy}");
        }
        return string.Join(", ", parts);
    }

    private static string GetKey(CloudNode credential)
    {
        string? fingerprint = CertificateInspector.GetKeyFingerprint(credential);
        return fingerprint == null ? credential.ID : CloudIDs.ForCertificate(fingerprint);
    }
}
