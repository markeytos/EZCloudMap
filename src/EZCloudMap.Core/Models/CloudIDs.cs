namespace EZCloudMap.Core.Models;

public static class CloudIDs
{
    public const string Internet = "internet";
    public const string RootScope = "/";
    public const string EveryApp = "tenant:every-app";

    public const string LimitedRoleMarker = "/limited/";

    private const string ManagementGroupPrefix = "/providers/microsoft.management/managementgroups/";

    public static string ForAzure(string resourceID)
    {
        string trimmed = resourceID.Trim().ToLowerInvariant();
        return trimmed == RootScope ? trimmed : trimmed.TrimEnd('/');
    }

    public static string ForEntra(string objectID)
    {
        return "entra:" + objectID.ToLowerInvariant();
    }

    public static string ForDirectoryRole(string roleDefinitionID)
    {
        return "directory-role:" + roleDefinitionID.ToLowerInvariant();
    }

    public static string ForLimitedDirectoryRole(string directoryRoleNodeID, string directoryScope)
    {
        return $"{directoryRoleNodeID}{LimitedRoleMarker}{directoryScope.Trim('/')}".ToLowerInvariant();
    }

    public static string ForGraphPermission(string permission)
    {
        return "graph-permission:" + permission.ToLowerInvariant();
    }

    public static string ForCredential(string ownerObjectID, string credentialID)
    {
        return $"credential:{ownerObjectID}:{credentialID}".ToLowerInvariant();
    }

    public static string ForCertificate(string keyFingerprint)
    {
        return "certificate:" + keyFingerprint.ToLowerInvariant();
    }

    public static string ForManagementGroup(string managementGroupName)
    {
        return ManagementGroupPrefix + managementGroupName.ToLowerInvariant();
    }

    public static string ForSubscription(string subscriptionID)
    {
        return "/subscriptions/" + subscriptionID.ToLowerInvariant();
    }

    public static string? GetSubscriptionID(string azureID)
    {
        string[] segments = azureID.Split('/', StringSplitOptions.RemoveEmptyEntries);
        bool isInSubscription = segments.Length >= 2 && segments[0] == "subscriptions";
        return isInSubscription ? segments[1] : null;
    }

    /// The scope a role assignment on this ID is inherited from, or null at the top.
    public static string? GetContainer(string azureID)
    {
        if (azureID == RootScope)
        {
            return null;
        }
        string[] segments = azureID.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments[0] != "subscriptions")
        {
            return RootScope;
        }
        if (segments.Length <= 2)
        {
            return null;
        }
        if (segments.Length <= 4 || segments[2] != "resourcegroups")
        {
            return "/" + string.Join('/', segments.Take(2));
        }
        // .../providers/{namespace}/{type}/{name}[/{childType}/{childName}]
        bool isChildResource = segments.Length > 8;
        return "/" + string.Join('/', segments.Take(isChildResource ? segments.Length - 2 : 4));
    }
}
