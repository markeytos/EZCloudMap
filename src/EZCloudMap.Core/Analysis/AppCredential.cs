using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// One way an app can sign in, with a verdict on it.
public class AppCredential
{
    private static readonly TimeSpan ExpiresSoon = TimeSpan.FromDays(30);
    private static readonly TimeSpan LongestLife = TimeSpan.FromDays(366);

    public CloudNode App { get; }
    public CloudNode Credential { get; }
    public CertificateDetails? Certificate { get; }
    public DateTimeOffset? ExpiresOn { get; }
    public bool IsExpired { get; }
    public bool IsExpiringSoon { get; }

    public AppCredential(
        CloudNode app,
        CloudNode credential,
        CertificateDetails? certificate,
        DateTimeOffset scannedAt
    )
    {
        App = app;
        Credential = credential;
        Certificate = certificate;
        ExpiresOn = credential.GetDate(SettingNames.ExpiresOn);
        IsExpired = ExpiresOn < scannedAt;
        IsExpiringSoon = !IsExpired && ExpiresOn < scannedAt.Add(ExpiresSoon);
    }

    public string CredentialType
    {
        get { return Credential.GetSetting(SettingNames.CredentialType) ?? ""; }
    }

    public bool IsFromTrustedCA
    {
        get { return Certificate?.Origin == CertificateOrigin.TrustedCA; }
    }

    public bool IsLongLived
    {
        get { return ExpiresOn - Credential.GetDate(SettingNames.StartsOn) > LongestLife; }
    }

    public string Verdict
    {
        get
        {
            if (IsExpired)
            {
                return "Expired";
            }
            switch (CredentialType)
            {
                case CredentialTypes.Federated:
                    return "No credential to steal";
                case CredentialTypes.Secret:
                    return "Client secret";
            }
            return Certificate?.Origin switch
            {
                CertificateOrigin.TrustedCA => "Issued by your CA",
                CertificateOrigin.SelfSigned => "Self-signed",
                CertificateOrigin.UnknownCA => "CA not recognised",
                _ => "Certificate not readable",
            };
        }
    }

    public static List<AppCredential> FindAll(TenantGraph graph, CertificateInspector inspector)
    {
        List<AppCredential> credentials = [];
        foreach (CloudNode credential in graph.GetNodes(NodeTypes.Credential))
        {
            CloudNode? app = graph
                .GetOutgoing(credential.ID, EdgeKinds.Credential)
                .Select(edge => graph.Find(edge.To))
                .FirstOrDefault();
            if (app == null)
            {
                continue;
            }
            bool isCertificate =
                credential.GetSetting(SettingNames.CredentialType) == CredentialTypes.Certificate;
            credentials.Add(
                new AppCredential(
                    app,
                    credential,
                    isCertificate ? inspector.Inspect(credential) : null,
                    graph.Snapshot.ScannedAt
                )
            );
        }
        return credentials;
    }
}
