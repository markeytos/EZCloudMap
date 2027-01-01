using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis.Checks;

public static class AppChecks
{
    public static List<Finding> Run(TenantGraph graph, List<AppCredential> credentials)
    {
        List<Finding> findings = [];
        List<IGrouping<string, AppCredential>> credentialsByApp = credentials
            .Where(credential => !credential.IsExpired)
            .GroupBy(credential => credential.App.ID)
            .ToList();
        foreach (IGrouping<string, AppCredential> appCredentials in credentialsByApp)
        {
            AddCredentialFindings(findings, appCredentials.First().App, appCredentials.ToList());
        }
        AddSharedCertificateFindings(findings, graph);
        findings.AddRange(FindTakeovers(graph));
        foreach (CloudNode app in graph.GetNodes(NodeTypes.App))
        {
            List<string> guestOwners = graph
                .GetIncoming(app.ID, EdgeKinds.Owner)
                .Select(edge => graph.Find(edge.From))
                .Where(owner => owner?.GetSetting(SettingNames.UserType) == "Guest")
                .Select(owner => owner!.Name)
                .ToList();
            if (guestOwners.Count > 0)
            {
                findings.Add(
                    new Finding(
                        "app-guest-owner",
                        FindingAreas.Apps,
                        Severity.High,
                        $"A guest owns the app {app.Name}",
                        $"{string.Join(", ", guestOwners)} can add a credential and sign in as the app.",
                        "Remove the guest as owner.",
                        app.ID
                    )
                );
            }
        }
        return findings;
    }

    private static List<Finding> FindTakeovers(TenantGraph graph)
    {
        List<Finding> findings = [];
        List<CloudNode> identities =
        [
            .. graph.GetNodes(NodeTypes.App),
            .. graph.GetNodes(NodeTypes.ManagedIdentity),
        ];
        foreach (CloudNode identity in identities)
        {
            List<CloudNode> holders = [identity, .. graph.GetGroupsOf(identity.ID)];
            List<string> takeovers = holders
                .SelectMany(holder =>
                    graph
                        .GetOutgoing(holder.ID, EdgeKinds.GraphPermission)
                        .Concat(graph.GetOutgoing(holder.ID, EdgeKinds.DirectoryRole))
                )
                .Select(edge => graph.Find(edge.To))
                .Where(node => node != null && TakeoverAccess.IsTakeover(node))
                .Select(node => node!.Name)
                .Distinct()
                .ToList();
            if (takeovers.Count > 0)
            {
                findings.Add(
                    new Finding(
                        "app-takeover",
                        FindingAreas.Apps,
                        Severity.High,
                        $"{identity.Name} can take over the tenant",
                        $"It holds {string.Join(", ", takeovers)}, which is enough to give itself anything else.",
                        "Replace the permission with a narrower one, or limit it to the objects it needs.",
                        identity.ID
                    )
                );
            }
            else if (holders.Any(holder => HoldsGroupManagement(graph, holder)))
            {
                findings.Add(
                    new Finding(
                        "app-manages-groups",
                        FindingAreas.Apps,
                        Severity.Medium,
                        $"{identity.Name} can add members to any ordinary group",
                        "It can put itself in a group that holds Azure roles, and gets whatever that group has.",
                        "Use a permission for the groups it needs, or protect the groups that hold roles by making them role-assignable.",
                        identity.ID
                    )
                );
            }
        }
        return findings;
    }

    private static bool HoldsGroupManagement(TenantGraph graph, CloudNode holder)
    {
        return graph
            .GetOutgoing(holder.ID, EdgeKinds.GraphPermission)
            .Concat(graph.GetOutgoing(holder.ID, EdgeKinds.DirectoryRole))
            .Any(edge => graph.Find(edge.To) is { } access && TakeoverAccess.ManagesGroups(access));
    }

    private static void AddSharedCertificateFindings(List<Finding> findings, TenantGraph graph)
    {
        AccessMapBuilder maps = new(graph);
        foreach (SharedCertificate certificate in graph.SharedCertificates)
        {
            bool opensTenant = maps.CanTakeOverTenant(certificate.ID);
            string appNames = string.Join(", ", certificate.Apps.Select(app => app.Name));
            findings.Add(
                new Finding(
                    "app-shared-certificate",
                    FindingAreas.Apps,
                    opensTenant ? Severity.Critical : Severity.High,
                    $"{certificate.Apps.Count} apps share the certificate {certificate.Name}",
                    $"{appNames} accept the same private key. Whoever gets it from one of them can sign in as all of them"
                        + (opensTenant ? ", and that is enough to take over the tenant." : "."),
                    "Give every app its own certificate, or a managed identity where that works.",
                    certificate.ID
                )
            );
        }
    }

    private static void AddCredentialFindings(
        List<Finding> findings,
        CloudNode app,
        List<AppCredential> credentials
    )
    {
        int secretCount = credentials.Count(credential =>
            credential.CredentialType == CredentialTypes.Secret
        );
        if (secretCount > 0)
        {
            findings.Add(
                new Finding(
                    "app-secret",
                    FindingAreas.Apps,
                    Severity.Medium,
                    $"{app.Name} signs in with a client secret",
                    "A secret is a password. It gets copied into scripts, tickets and logs.",
                    "Use a managed identity, a federated credential, or a certificate from your CA.",
                    app.ID
                )
            );
        }
        AddCertificateFinding(findings, app, credentials, CertificateOrigin.SelfSigned);
        AddCertificateFinding(findings, app, credentials, CertificateOrigin.UnknownCA);
        if (credentials.Any(credential => credential.IsLongLived))
        {
            findings.Add(
                new Finding(
                    "app-long-lived",
                    FindingAreas.Apps,
                    Severity.Low,
                    $"{app.Name} has a credential that lasts more than a year",
                    "If it leaks, it keeps working until someone notices.",
                    "Issue shorter credentials and renew them automatically.",
                    app.ID
                )
            );
        }
        // Only a problem when nothing newer is ready to take over.
        if (credentials.All(credential => credential.IsExpiringSoon))
        {
            DateTimeOffset lastDay = credentials.Max(credential => credential.ExpiresOn)!.Value;
            findings.Add(
                new Finding(
                    "app-expiring",
                    FindingAreas.Apps,
                    Severity.Medium,
                    $"{app.Name} stops working on {lastDay:d MMM yyyy}",
                    "All its credentials expire within 30 days.",
                    "Add a new credential and switch the app to it.",
                    app.ID
                )
            );
        }
    }

    private static void AddCertificateFinding(
        List<Finding> findings,
        CloudNode app,
        List<AppCredential> credentials,
        CertificateOrigin origin
    )
    {
        int certificateCount = credentials.Count(credential => credential.Certificate?.Origin == origin);
        if (certificateCount == 0)
        {
            return;
        }
        bool isSelfSigned = origin == CertificateOrigin.SelfSigned;
        findings.Add(
            new Finding(
                isSelfSigned ? "app-self-signed" : "app-unknown-ca",
                FindingAreas.Apps,
                Severity.Medium,
                isSelfSigned
                    ? $"{app.Name} uses a self-signed certificate"
                    : $"{app.Name} uses a certificate from a CA you haven’t listed",
                isSelfSigned
                    ? "Nobody vouched for it, and it can’t be revoked if the key leaks."
                    : "Its signature doesn’t match any CA you told EZCloudMap to trust.",
                isSelfSigned
                    ? "Issue the certificate from your own CA."
                    : "Add the CA to the trusted list if it is yours. If not, replace the certificate.",
                app.ID
            )
        );
    }
}
