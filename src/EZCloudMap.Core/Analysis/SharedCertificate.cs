using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// One private key that several apps accept. Whoever gets it can sign in as every one of them.
public class SharedCertificate
{
    public string ID { get; }
    public string Name { get; }
    public List<CloudNode> Apps { get; }
    public List<CloudNode> Credentials { get; }

    public SharedCertificate(string id, string name, List<CloudNode> apps, List<CloudNode> credentials)
    {
        ID = id;
        Name = name;
        Apps = apps;
        Credentials = credentials;
    }

    public List<CloudNode> GetOtherApps(string appID)
    {
        return Apps.Where(app => app.ID != appID).ToList();
    }

    /// Expired certificates are left out, because nobody can sign in with them anymore.
    public static List<SharedCertificate> FindAll(TenantGraph graph)
    {
        ILookup<string, CloudNode> credentialsByKey = graph
            .GetNodes(NodeTypes.Credential)
            .Where(credential => !(credential.GetDate(SettingNames.ExpiresOn) < graph.Snapshot.ScannedAt))
            .Where(credential => CertificateInspector.GetKeyFingerprint(credential) != null)
            .ToLookup(credential => CertificateInspector.GetKeyFingerprint(credential)!);
        List<SharedCertificate> sharedCertificates = [];
        foreach (IGrouping<string, CloudNode> sameKey in credentialsByKey)
        {
            List<CloudNode> credentials = sameKey.ToList();
            List<CloudNode> apps = credentials
                .SelectMany(credential => graph.GetOutgoing(credential.ID, EdgeKinds.Credential))
                .Select(edge => graph.Find(edge.To))
                .Where(app => app != null)
                .Select(app => app!)
                .DistinctBy(app => app.ID)
                .OrderBy(app => app.Name, StringComparer.OrdinalIgnoreCase)
                .ToList();
            // An app registration and its service principal can both list the certificate. That is
            // still one app.
            if (apps.Count > 1)
            {
                string name = new CertificateInspector([]).Inspect(credentials[0]).Subject;
                sharedCertificates.Add(
                    new SharedCertificate(CloudIDs.ForCertificate(sameKey.Key), name, apps, credentials)
                );
            }
        }
        return sharedCertificates
            .OrderByDescending(certificate => certificate.Apps.Count)
            .ThenBy(certificate => certificate.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
