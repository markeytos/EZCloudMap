using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// Entra roles and Graph permissions that let the holder give itself anything else in the tenant.
public static class TakeoverAccess
{
    private static readonly List<string> TakeoverRoles =
    [
        "Global Administrator", "Privileged Role Administrator", "Privileged Authentication Administrator",
        "Application Administrator", "Cloud Application Administrator", "Hybrid Identity Administrator",
        "Partner Tier1 Support", "Partner Tier2 Support",
        // These can change how a whole domain signs in, and so sign in as anyone in it.
        "Security Administrator", "Domain Name Administrator", "External Identity Provider Administrator",
    ];

    private static readonly List<string> TakeoverPermissions =
    [
        "Application.ReadWrite.All", "AppRoleAssignment.ReadWrite.All",
        "RoleManagement.ReadWrite.Directory", "PrivilegedAccess.ReadWrite.AzureAD",
        "PrivilegedAssignmentSchedule.ReadWrite.EntraAppRole",
        "PrivilegedAccess.ReadWrite.AzureADGroup", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup",
        "RoleAssignmentSchedule.ReadWrite.Directory", "UserAuthenticationMethod.ReadWrite.All",
        // Each of these alone gives any user a new way to sign in, without a password or MFA.
        "UserAuthMethod-TAP.ReadWrite.All", "UserAuthMethod-Passkey.ReadWrite.All", "UserAuthMethod-QR.ReadWrite.All",
        "Policy.ReadWrite.PermissionGrant", "RoleEligibilitySchedule.ReadWrite.Directory",
        "PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup",
        // Microsoft lists it as enough to add a credential to any app.
        "Directory.ReadWrite.All",
        // Access packages can hand out Entra roles and app permissions, also to the app itself.
        "EntitlementManagement.ReadWrite.All",
        // These can change how a whole domain signs in.
        "Domain.ReadWrite.All", "Domain-InternalFederation.ReadWrite.All",
    ];

    // Also enough over one app, when the role is limited to it.
    private static readonly List<string> AppAdminRoles =
    [
        "Application Administrator", "Cloud Application Administrator",
    ];

    // These can change the members of any group except the protected ones that may hold Entra roles.
    private static readonly List<string> GroupManagerRoles =
    [
        "Directory Writers", "Groups Administrator", "Identity Governance Administrator",
        "Intune Administrator", "Knowledge Administrator", "Knowledge Manager",
        "User Administrator", "Windows 365 Administrator",
    ];

    private static readonly List<string> GroupManagerPermissions =
    [
        "Group.ReadWrite.All", "GroupMember.ReadWrite.All",
    ];

    private static readonly List<string> RolesAnyoneMayReset =
    [
        "Directory Readers", "Guest Inviter", "Password Administrator",
    ];

    private static readonly List<string> ReaderRoles =
    [
        "Message Center Reader", "Reports Reader", "User Experience Success Manager",
        "Usage Summary Reports Reader",
    ];

    // Who can set the password of whom, as listed on the Microsoft Learn page "Privileged roles and
    // permissions in Microsoft Entra ID". All of them can do it for people without an admin role, who
    // can still own a subscription.
    private static readonly Dictionary<string, List<string>> ResettableRoles = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Authentication Administrator"] = [.. RolesAnyoneMayReset, .. ReaderRoles, "Authentication Administrator"],
        ["Helpdesk Administrator"] = [.. RolesAnyoneMayReset, .. ReaderRoles, "Helpdesk Administrator"],
        ["Password Administrator"] = RolesAnyoneMayReset,
        ["User Administrator"] =
        [
            .. RolesAnyoneMayReset, .. ReaderRoles, "Groups Administrator", "Helpdesk Administrator",
            "User Administrator",
        ],
        ["Security Operator"] = [],
        ["Entra SOC Identity Responder"] = [],
    };

    private static readonly List<string> PasswordResetPermissions =
    [
        "User-PasswordProfile.ReadWrite.All",
    ];

    private static readonly List<string> HarmlessGrantPolicies =
    [
        "microsoft-application-admin", "microsoft-user-default-",
    ];

    public static bool ResetsPasswords(CloudNode node)
    {
        switch (node.Type)
        {
            case NodeTypes.DirectoryRole:
                return ResettableRoles.ContainsKey(node.Name)
                    || AllowsAny(node, action => action == "microsoft.directory/users/password/update");
            case NodeTypes.GraphPermission:
                return PasswordResetPermissions.Contains(node.Name, StringComparer.OrdinalIgnoreCase);
            default:
                return false;
        }
    }

    /// Whether everyone who resets passwords can do it for someone who holds these Entra roles.
    public static bool IsResettableByAll(List<CloudNode> heldRoles)
    {
        return heldRoles.All(role => RolesAnyoneMayReset.Contains(role.Name, StringComparer.OrdinalIgnoreCase));
    }

    public static bool CanReset(CloudNode resettingRole, List<CloudNode> heldRoles)
    {
        return resettingRole.Type == NodeTypes.DirectoryRole
            && ResettableRoles.TryGetValue(resettingRole.Name, out List<string>? resettableRoles)
            && heldRoles.All(role => resettableRoles.Contains(role.Name, StringComparer.OrdinalIgnoreCase));
    }

    public static bool ManagesGroups(CloudNode node)
    {
        switch (node.Type)
        {
            case NodeTypes.DirectoryRole:
                return GroupManagerRoles.Contains(node.Name, StringComparer.OrdinalIgnoreCase)
                    || AllowsAny(node, ChangesGroupMembers);
            case NodeTypes.GraphPermission:
                return GroupManagerPermissions.Contains(node.Name, StringComparer.OrdinalIgnoreCase);
            default:
                return false;
        }
    }

    public static bool IsTakeover(CloudNode node)
    {
        switch (node.Type)
        {
            case NodeTypes.DirectoryRole:
                return TakeoverRoles.Contains(node.Name, StringComparer.OrdinalIgnoreCase)
                    || AllowsAny(node, LetsInAsAnApp)
                    || AllowsAny(node, GrantsAnyPermission);
            case NodeTypes.GraphPermission:
                return TakeoverPermissions.Contains(node.Name, StringComparer.OrdinalIgnoreCase);
            default:
                return false;
        }
    }

    /// The one app or group that this role gives its holder, when the role is limited to it.
    public static string? GetControlledPrincipal(CloudNode node)
    {
        if (node.Type != NodeTypes.DirectoryRole)
        {
            return null;
        }
        List<string> actions = node.GetList(SettingNames.Actions);
        if (node.GetSetting(SettingNames.ScopedApp) is { } appID)
        {
            bool isAppAdmin = AppAdminRoles.Any(role =>
                node.Name.StartsWith(role + ",", StringComparison.OrdinalIgnoreCase)
            );
            return isAppAdmin || actions.Any(LetsInAsAnApp) ? appID : null;
        }
        // Entra only accepts custom roles over a single group.
        return actions.Any(ChangesGroupMembers) ? node.GetSetting(SettingNames.ScopedGroup) : null;
    }

    /// Custom roles have any name, so what counts is what they allow over the whole tenant.
    private static bool AllowsAny(CloudNode role, Func<string, bool> isWanted)
    {
        return role.IsSettingTrue(SettingNames.CustomRole)
            && role.GetSetting(SettingNames.DirectoryScope) == null
            && role.GetList(SettingNames.Actions).Any(action => isWanted(action.ToLowerInvariant()));
    }

    private static bool LetsInAsAnApp(string action)
    {
        return (IsAbout(action, "applications") || IsAbout(action, "serviceprincipals"))
            && (action.EndsWith("/credentials/update") || ChangesOwnersOrEverything(action));
    }

    private static bool ChangesGroupMembers(string action)
    {
        return IsAbout(action, "groups")
            && (
                action.EndsWith("/members/update")
                || action.EndsWith("/dynamicmembershiprule/update")
                || ChangesOwnersOrEverything(action)
            );
    }

    /// The policy at the end of this action says which permissions the holder can grant to an app.
    /// Only the ones known to leave out the strong permissions are harmless.
    private static bool GrantsAnyPermission(string action)
    {
        const string grantAction = "microsoft.directory/serviceprincipals/managepermissiongrantsforall.";
        return action.StartsWith(grantAction)
            && !HarmlessGrantPolicies.Any(action[grantAction.Length..].StartsWith);
    }

    private static bool ChangesOwnersOrEverything(string action)
    {
        return action.EndsWith("/owners/update")
            || action.EndsWith("/allproperties/update")
            || action.EndsWith("/allproperties/alltasks");
    }

    /// Also matches a narrower kind, such as applications.myorganization.
    private static bool IsAbout(string action, string objects)
    {
        string prefix = "microsoft.directory/" + objects;
        return action.StartsWith(prefix + "/") || action.StartsWith(prefix + ".");
    }
}
