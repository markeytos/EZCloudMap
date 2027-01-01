using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis.Checks;

public static class DataChecks
{
    private static readonly List<string> OldTlsVersions = ["1.0", "1.1", "TLS1_0", "TLS1_1", "Tls10", "Tls11"];

    public static List<Finding> Run(TenantGraph graph)
    {
        List<Finding> findings = [];
        foreach (CloudNode resource in graph.GetSensitiveResources())
        {
            AddTypeFindings(findings, resource);
            string? minimumTls = resource.GetSetting(SettingNames.MinimumTls);
            if (minimumTls != null && OldTlsVersions.Contains(minimumTls, StringComparer.OrdinalIgnoreCase))
            {
                findings.Add(
                    new Finding(
                        "data-old-tls",
                        FindingAreas.Data,
                        Severity.Medium,
                        $"{resource.Name} still accepts old encryption",
                        $"The minimum TLS version is {minimumTls}. Versions before 1.2 are broken.",
                        "Set the minimum TLS version to 1.2.",
                        resource.ID
                    )
                );
            }
        }
        return findings;
    }

    private static void AddTypeFindings(List<Finding> findings, CloudNode resource)
    {
        switch (resource.GetSetting(SettingNames.ResourceType))
        {
            case ResourceTypes.KeyVault:
                if (!resource.IsSettingTrue(SettingNames.PurgeProtection))
                {
                    findings.Add(
                        Make("data-vault-purge", Severity.Medium, resource,
                            $"Secrets in {resource.Name} can be deleted for good",
                            "Purge protection is off, so one bad actor can destroy every secret and key.",
                            "Turn on purge protection. It can’t be turned off again.")
                    );
                }
                if (resource.IsSettingFalse(SettingNames.RbacAuthorization))
                {
                    findings.Add(
                        Make("data-vault-policies", Severity.Medium, resource,
                            $"{resource.Name} uses access policies, not roles",
                            "Anyone who can edit the vault, such as a Contributor, can add themselves and read every secret.",
                            "Switch the vault to role-based access.")
                    );
                }
                break;
            case ResourceTypes.StorageAccount:
                if (resource.IsSettingTrue(SettingNames.AnonymousAccess))
                {
                    findings.Add(
                        Make("data-storage-anonymous", Severity.Medium, resource,
                            $"{resource.Name} allows containers to be public",
                            "Any container in it can be opened to the world with one setting. We don’t check which ones are.",
                            "Turn off “allow blob anonymous access” unless the account hosts a public site.")
                    );
                }
                if (resource.IsSettingTrue(SettingNames.SharedKeyAccess))
                {
                    findings.Add(
                        Make("data-storage-keys", Severity.Low, resource,
                            $"{resource.Name} accepts account keys",
                            "A key gives full access, never expires, and can’t be traced to a person.",
                            "Move apps to Entra sign-in, then turn off shared key access.")
                    );
                }
                break;
            case ResourceTypes.SqlServer:
                if (!resource.IsSettingTrue(SettingNames.EntraOnlySignIn))
                {
                    findings.Add(
                        Make("data-sql-passwords", Severity.Medium, resource,
                            $"{resource.Name} accepts SQL passwords",
                            "Passwords skip multifactor sign-in and Conditional Access.",
                            "Turn on Entra-only authentication.")
                    );
                }
                break;
            case ResourceTypes.Kubernetes:
                if (!resource.IsSettingTrue(SettingNames.LocalAuthDisabled))
                {
                    findings.Add(
                        Make("data-aks-local", Severity.Medium, resource,
                            $"{resource.Name} still has its built-in admin account",
                            "Its certificate skips Entra sign-in and can’t be traced to a person.",
                            "Turn off local accounts on the cluster.")
                    );
                }
                break;
            case ResourceTypes.ContainerRegistry:
                if (resource.IsSettingTrue(SettingNames.AdminUser))
                {
                    findings.Add(
                        Make("data-registry-admin", Severity.Medium, resource,
                            $"The admin user is on for {resource.Name}",
                            "One shared password can replace the images your services run.",
                            "Turn off the admin user and give each app its own role.")
                    );
                }
                break;
            case ResourceTypes.CosmosDB:
            case ResourceTypes.ServiceBus:
            case ResourceTypes.EventHub:
                if (!resource.IsSettingTrue(SettingNames.LocalAuthDisabled))
                {
                    findings.Add(
                        Make("data-local-keys", Severity.Low, resource,
                            $"{resource.Name} accepts shared keys",
                            "A key works from anywhere and can’t be traced to a person.",
                            "Move apps to Entra sign-in, then turn off local authentication.")
                    );
                }
                break;
        }
    }

    private static Finding Make(
        string checkID,
        Severity severity,
        CloudNode resource,
        string title,
        string reason,
        string fix
    )
    {
        return new Finding(checkID, FindingAreas.Data, severity, title, reason, fix, resource.ID);
    }
}
