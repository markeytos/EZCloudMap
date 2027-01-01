using System.Text.RegularExpressions;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// What a change looks like in the logs: the table it lands in, and the operations a rule has to look
/// for. The names come from Microsoft's lists of Azure permissions and Entra audit activities.
public class LoggedEvent
{
    public const string ActivityTable = "AzureActivity";
    public const string EntraAuditTable = "AuditLogs";

    // Text in quotes comes first and is kept, because “//” in a web address starts no comment.
    // A closing quote is optional, or a line full of open ones would take very long.
    private static readonly Regex TextOrComment = new(
        """(```[\s\S]*?```|~~~[\s\S]*?~~~|@"(?:[^"\r\n]|"")*"?|@'(?:[^'\r\n]|'')*'?|"(?:\\.|[^"\\\r\n])*"?|'(?:\\.|[^'\\\r\n])*'?)|//[^\r\n]*"""
    );

    public string Table { get; }
    public string Description { get; }
    public List<LoggedOperation> Operations { get; }

    private LoggedEvent(string table, string description, List<LoggedOperation> operations)
    {
        Table = table;
        Description = description;
        Operations = operations;
    }

    private static readonly LoggedEvent AzureRoleGiven = new(
        ActivityTable, "Azure role assignments", [LoggedOperation.Write("roleassignments")]);
    private static readonly LoggedEvent AzureRoleRemoved = new(
        ActivityTable, "removed Azure role assignments", [LoggedOperation.Delete("roleassignments")]);
    private static readonly LoggedEvent EligibleAzureRole = new(
        ActivityTable, "Azure roles that someone can activate",
        [LoggedOperation.Write("roleeligibilityschedulerequests")]);
    private static readonly LoggedEvent RoleDefinition = new(
        ActivityTable, "changed role definitions", [LoggedOperation.Write("roledefinitions")]);
    private static readonly LoggedEvent NetworkRules = new(
        ActivityTable, "network and firewall rules",
        [
            LoggedOperation.Write("securityrules"), LoggedOperation.Write("networksecuritygroups"),
            LoggedOperation.Write("firewallrules"),
        ]);
    // Both adding and removing an access policy are a write on the vault.
    private static readonly LoggedEvent VaultAccessPolicy = new(
        ActivityTable, "Key Vault access policies",
        [LoggedOperation.Write("vaults"), LoggedOperation.Write("vaults/accesspolicies")]);
    private static readonly LoggedEvent LoggingChanged = new(
        ActivityTable, "changed diagnostic settings", [LoggedOperation.Write("diagnosticsettings")]);
    private static readonly LoggedEvent LoggingRemoved = new(
        ActivityTable, "logs being turned off", [LoggedOperation.Delete("diagnosticsettings")]);
    private static readonly LoggedEvent DefenderPlan = new(
        ActivityTable, "Defender plans being turned off", [LoggedOperation.Write("pricings")]);
    private static readonly LoggedEvent EntraRoleGiven = new(
        EntraAuditTable, "Entra role assignments",
        [LoggedOperation.Activity("add member to role"), LoggedOperation.Activity("add scoped member to role")]);
    private static readonly LoggedEvent EligibleEntraRoleGiven = new(
        EntraAuditTable, "Entra roles that someone can activate",
        [LoggedOperation.Activity("add eligible member to role")]);
    private static readonly LoggedEvent EntraRoleRemoved = new(
        EntraAuditTable, "removed Entra role assignments",
        [
            LoggedOperation.Activity("remove member from role"),
            LoggedOperation.Activity("remove scoped member from role"),
        ]);
    private static readonly LoggedEvent EligibleEntraRoleRemoved = new(
        EntraAuditTable, "removed Entra roles that someone could activate",
        [LoggedOperation.Activity("remove eligible member from role")]);
    private static readonly LoggedEvent EntraRoleDefinition = new(
        EntraAuditTable, "changed Entra role definitions", [LoggedOperation.Activity("update role definition")]);
    private static readonly LoggedEvent ConditionalAccessAdded = new(
        EntraAuditTable, "new Conditional Access policies",
        [LoggedOperation.ConditionalAccess("add")]);
    private static readonly LoggedEvent ConditionalAccessEdited = new(
        EntraAuditTable, "changed Conditional Access policies",
        [LoggedOperation.ConditionalAccess("update")]);
    private static readonly LoggedEvent ConditionalAccessRemoved = new(
        EntraAuditTable, "deleted Conditional Access policies",
        [LoggedOperation.ConditionalAccess("delete")]);
    private static readonly LoggedEvent MemberAdded = new(
        EntraAuditTable, "group membership", [LoggedOperation.Activity("add member to group")]);
    private static readonly LoggedEvent MemberRemoved = new(
        EntraAuditTable, "people leaving groups", [LoggedOperation.Activity("remove member from group")]);
    private static readonly LoggedEvent GroupOwnerAdded = new(
        EntraAuditTable, "new group owners", [LoggedOperation.Activity("add owner to group")]);
    private static readonly LoggedEvent GroupOwnerRemoved = new(
        EntraAuditTable, "removed group owners", [LoggedOperation.Activity("remove owner from group")]);
    private static readonly LoggedEvent CredentialAdded = new(
        EntraAuditTable, "new app credentials",
        [
            LoggedOperation.Activity("certificates and secrets"),
            LoggedOperation.Activity("add service principal credentials"),
            LoggedOperation.Activity("keydescription"),
        ]);
    private static readonly LoggedEvent CredentialRemoved = new(
        EntraAuditTable, "removed app credentials",
        [
            LoggedOperation.Activity("certificates and secrets"),
            LoggedOperation.Activity("remove service principal credentials"),
            LoggedOperation.Activity("keydescription"),
        ]);
    // Trust in another sign-in service holds no secret, so it is logged as a plain “Update application”
    // with this property, and rules for new secrets miss it.
    private static readonly LoggedEvent FederatedCredential = new(
        EntraAuditTable, "federated app credentials", [LoggedOperation.Activity("federatedidentitycredentials")]);
    private static readonly LoggedEvent AppOwnerAdded = new(
        EntraAuditTable, "new app owners",
        [LoggedOperation.Activity("add owner to application"), LoggedOperation.Activity("add owner to service principal")]);
    private static readonly LoggedEvent AppOwnerRemoved = new(
        EntraAuditTable, "removed app owners",
        [
            LoggedOperation.Activity("remove owner from application"),
            LoggedOperation.Activity("remove owner from service principal"),
        ]);
    private static readonly LoggedEvent AccountEnabled = new(
        EntraAuditTable, "accounts that were enabled or disabled",
        [LoggedOperation.Activity("enable account"), LoggedOperation.Activity("disable account")]);
    private static readonly LoggedEvent UserRestored = new(
        EntraAuditTable, "deleted accounts that were restored", [LoggedOperation.Activity("restore user")]);
    private static readonly LoggedEvent UserUsableAgain = new(
        EntraAuditTable, "deleted accounts that were restored or enabled",
        [LoggedOperation.Activity("restore user"), LoggedOperation.Activity("enable account")]);
    private static readonly LoggedEvent UserDeleted = new(
        EntraAuditTable, "deleted accounts", [LoggedOperation.Activity("delete user")]);
    private static readonly LoggedEvent GroupRestored = new(
        EntraAuditTable, "deleted groups that were restored", [LoggedOperation.Activity("restore group")]);
    private static readonly LoggedEvent GroupDeleted = new(
        EntraAuditTable, "deleted groups", [LoggedOperation.Activity("delete group")]);
    private static readonly LoggedEvent AppRestored = new(
        EntraAuditTable, "deleted apps that were restored",
        [LoggedOperation.Activity("restore application"), LoggedOperation.Activity("restore service principal")]);
    private static readonly LoggedEvent AppAdded = new(
        EntraAuditTable, "new apps",
        [LoggedOperation.Activity("add application"), LoggedOperation.Activity("add service principal")]);
    private static readonly LoggedEvent AppEdited = new(
        EntraAuditTable, "changed apps",
        [LoggedOperation.Activity("update application"), LoggedOperation.Activity("update service principal")]);
    private static readonly LoggedEvent AppRemoved = new(
        EntraAuditTable, "deleted apps",
        [LoggedOperation.Activity("delete application"), LoggedOperation.Activity("remove service principal")]);
    private static readonly LoggedEvent PermissionGranted = new(
        EntraAuditTable, "app permission grants",
        [
            LoggedOperation.Activity("add app role assignment to service principal"),
            LoggedOperation.Activity("consent to application"),
        ]);
    private static readonly LoggedEvent PermissionRemoved = new(
        EntraAuditTable, "removed app permissions",
        [LoggedOperation.Activity("remove app role assignment from service principal")]);

    /// What a tenant should have at least one rule for, the most important first.
    public static readonly List<LoggedEvent> WorthWatching =
    [
        AzureRoleGiven,
        EntraRoleGiven,
        CredentialAdded,
        PermissionGranted,
        LoggingRemoved,
        new(ActivityTable, "changes to Sentinel’s own rules",
            [.. WriteOrDelete("alertrules"), .. WriteOrDelete("automationrules")]),
        new(EntraAuditTable, "changes to Conditional Access",
            [.. ConditionalAccessEdited.Operations, .. ConditionalAccessRemoved.Operations]),
        MemberAdded,
        NetworkRules,
        VaultAccessPolicy,
        new(ActivityTable, "policies and locks",
            [
                .. WriteOrDelete("policyassignments"), LoggedOperation.Write("policyexemptions"),
                LoggedOperation.Delete("locks"),
            ]),
        DefenderPlan,
        new(ActivityTable, "new or deleted resources",
            [
                LoggedOperation.Write("deployments"), .. WriteOrDelete("virtualmachines"),
                LoggedOperation.Delete("resourcegroups"),
                LoggedOperation.Activity("\"/delete"), LoggedOperation.Activity("'/delete"),
            ]),
    ];

    public const int MostImportantCount = 7;

    private static readonly List<LoggedOperation> AllOperations = new List<LoggedEvent>
    {
        AzureRoleRemoved, EligibleAzureRole, RoleDefinition, LoggingChanged, EligibleEntraRoleGiven,
        EntraRoleRemoved, EligibleEntraRoleRemoved, ConditionalAccessAdded, MemberRemoved, GroupOwnerAdded,
        GroupOwnerRemoved, CredentialRemoved, FederatedCredential, AppOwnerAdded, AppOwnerRemoved,
        AccountEnabled, UserUsableAgain, UserDeleted, GroupRestored, GroupDeleted, AppRestored, AppAdded, AppEdited, AppRemoved, PermissionRemoved, EntraRoleDefinition,
    }
        .Concat(WorthWatching)
        .SelectMany(loggedEvent => loggedEvent.Operations)
        .Concat(ResourceTypes.Detailed.Select(GetObjectName).SelectMany(WriteOrDelete))
        .Concat(
            new List<string> { "virtualnetworkpeerings", "policyexemptions", "locks", "resourcegroups" }
                .SelectMany(WriteOrDelete)
        )
        .DistinctBy(operation => operation.FullName)
        .ToList();

    /// Null when we don't know how this change is logged.
    public static LoggedEvent? Find(TenantChange change, TenantGraph graph)
    {
        bool isRemoved = change.Key.StartsWith('-');
        List<string> keyParts = change.Key[1..].Split('|').ToList();
        bool isEligible = keyParts.Contains(CloudEdge.EligibleState);
        bool isOwner = keyParts.Contains(EdgeKinds.Owner);
        string changedID = keyParts[0];
        if (changedID.StartsWith("conditional-access:", StringComparison.Ordinal))
        {
            return isRemoved ? ConditionalAccessRemoved
                : keyParts.Count > 1 ? ConditionalAccessEdited
                : ConditionalAccessAdded;
        }
        switch (change.Topic)
        {
            case ChangeTopic.AzureRole when keyParts.Contains(EdgeKinds.Role):
                return isEligible ? EligibleAzureRole : isRemoved ? AzureRoleRemoved : AzureRoleGiven;
            case ChangeTopic.AzureRole:
                return RoleDefinition;
            case ChangeTopic.EntraRole when keyParts.ElementAtOrDefault(1) == SettingNames.Enabled:
                return AccountEnabled;
            case ChangeTopic.EntraRole when keyParts.ElementAtOrDefault(1) == SettingNames.State:
                bool isDeleted = keyParts.ElementAtOrDefault(2) == EntraCollector.DeletedState;
                return keyParts.ElementAtOrDefault(3) switch
                {
                    NodeTypes.Group => isDeleted ? GroupDeleted : GroupRestored,
                    NodeTypes.App => isDeleted ? AppRemoved : AppRestored,
                    _ when isDeleted => UserDeleted,
                    _ => keyParts.ElementAtOrDefault(2) == "enabled" ? UserUsableAgain : UserRestored,
                };
            case ChangeTopic.EntraRole when keyParts.ElementAtOrDefault(1) == SettingNames.Permissions:
                return EntraRoleDefinition;
            case ChangeTopic.EntraRole when isEligible:
                return isRemoved ? EligibleEntraRoleRemoved : EligibleEntraRoleGiven;
            case ChangeTopic.EntraRole:
                return isRemoved ? EntraRoleRemoved : EntraRoleGiven;
            case ChangeTopic.GroupMember when isOwner:
                return isRemoved ? GroupOwnerRemoved : GroupOwnerAdded;
            case ChangeTopic.GroupMember:
                return isRemoved ? MemberRemoved : MemberAdded;
            case ChangeTopic.AppCredential when isOwner:
                return isRemoved ? AppOwnerRemoved : AppOwnerAdded;
            case ChangeTopic.AppCredential when changedID.StartsWith("credential:", StringComparison.Ordinal):
                bool isFederated =
                    graph.Find(changedID)?.GetSetting(SettingNames.CredentialType) == CredentialTypes.Federated;
                return isFederated ? FederatedCredential : isRemoved ? CredentialRemoved : CredentialAdded;
            case ChangeTopic.AppCredential:
                return isRemoved ? AppRemoved : keyParts.Count > 1 ? AppEdited : AppAdded;
            case ChangeTopic.AppPermission:
                return isRemoved ? PermissionRemoved : PermissionGranted;
            case ChangeTopic.DataAccess:
                return VaultAccessPolicy;
            case ChangeTopic.Logging:
                return isRemoved ? LoggingRemoved : LoggingChanged;
            case ChangeTopic.Defender:
                return DefenderPlan;
            case ChangeTopic.SentinelRule:
                string ruleObject = changedID.Contains("/sentinel-automation/") ? "automationrules" : "alertrules";
                return new LoggedEvent(ActivityTable, "changes to Sentinel’s own rules", [Make(ruleObject, isRemoved)]);
            case ChangeTopic.NetworkRule:
                return FindNetworkEvent(change, keyParts, isRemoved);
            case ChangeTopic.Policy:
            case ChangeTopic.Resource:
                return FindResourceEvent(change.NodeID, isRemoved);
            default:
                return null;
        }
    }

    public bool IsWatchedBy(CloudNode rule)
    {
        string query = RemoveMisleadingParts(rule.GetSetting(SettingNames.Query) ?? "");
        return ReadsTable(query, Table) && Operations.Any(operation => operation.IsNamedIn(query));
    }

    private static bool ReadsTable(string query, string tableName)
    {
        return Regex.IsMatch(query, $@"(?<!\w){Regex.Escape(tableName)}(?!\w)", RegexOptions.IgnoreCase);
    }

    public static bool ReadsOtherWorkspaces(CloudNode rule)
    {
        string query = RemoveMisleadingParts(rule.GetSetting(SettingNames.Query) ?? "");
        return query.Contains("workspace(", StringComparison.OrdinalIgnoreCase);
    }

    /// Only the words that decide what a rule watches. A redacted snapshot keeps these, so that the
    /// answers stay right without showing the rule itself.
    public static string KeepWatchedWords(string query)
    {
        string plainQuery = RemoveMisleadingParts(query);
        List<string> words = AllOperations
            .SelectMany(operation => operation.KeepDecidingWords(plainQuery))
            .Concat(
                new List<string> { ActivityTable, EntraAuditTable }.Where(table => ReadsTable(plainQuery, table))
            )
            .Concat(
                new List<string> { "workspace(" }.Where(word =>
                    plainQuery.Contains(word, StringComparison.OrdinalIgnoreCase)
                )
            )
            .Distinct()
            .ToList();
        return string.Join("; ", words);
    }

    /// Which of these tables a rule reads. One that only a comment names doesn't count.
    public static List<string> FindTables(string query, List<string> tableNames)
    {
        string plainQuery = RemoveMisleadingParts(query);
        return tableNames
            .Where(tableName =>
                plainQuery.Contains(tableName, StringComparison.OrdinalIgnoreCase)
                && ReadsTable(plainQuery, tableName)
            )
            .ToList();
    }

    private static string RemoveMisleadingParts(string query)
    {
        string withoutComments = TextOrComment.Replace(query, "$1");
        // Activating a role starts with the same words as being given one.
        return Regex.Replace(
            withoutComments,
            @"(add|remove) member (to|from) role[a-z ]*\(PIM (activation|deactivate)[a-z ]*\)",
            "",
            RegexOptions.IgnoreCase
        );
    }

    private static LoggedEvent FindNetworkEvent(TenantChange change, List<string> keyParts, bool isRemoved)
    {
        if (keyParts.Contains(EdgeKinds.Peering))
        {
            return new LoggedEvent(ActivityTable, "connected networks", [Make("virtualnetworkpeerings", isRemoved)]);
        }
        if (keyParts.Contains(EdgeKinds.PrivateLink))
        {
            return new LoggedEvent(ActivityTable, "private endpoints", [Make("privateendpoints", isRemoved)]);
        }
        string resourceType = GetResourceType(change.NodeID) ?? "";
        switch (resourceType)
        {
            case ResourceTypes.NetworkSecurityGroup:
                return new LoggedEvent(ActivityTable, "network rules",
                    [LoggedOperation.Write("securityrules"), LoggedOperation.Write("networksecuritygroups")]);
            case ResourceTypes.VirtualMachine:
            case ResourceTypes.ScaleSet:
                return new LoggedEvent(ActivityTable, "network rules and public addresses",
                    [
                        LoggedOperation.Write("securityrules"), LoggedOperation.Write("networksecuritygroups"),
                        LoggedOperation.Write("networkinterfaces"),
                    ]);
            case ResourceTypes.SqlServer:
            case ResourceTypes.PostgreSql:
            case ResourceTypes.MySql:
                return new LoggedEvent(ActivityTable, "database firewall rules", [LoggedOperation.Write("firewallrules")]);
            default:
                // Other services keep their firewall inside their own settings.
                return FindResourceEvent(change.NodeID, isRemoved: false)
                    ?? NetworkRules;
        }
    }

    private static LoggedEvent? FindResourceEvent(string nodeID, bool isRemoved)
    {
        string? resourceType = GetResourceType(nodeID);
        if (resourceType == null)
        {
            return null;
        }
        string objectName = GetObjectName(resourceType);
        string description = isRemoved ? $"deleting {objectName}" : $"changes to {objectName}";
        return new LoggedEvent(ActivityTable, description, [Make(objectName, isRemoved)]);
    }

    // Something that was deleted is no longer in the snapshot, so its type comes from its ID.
    private static string? GetResourceType(string azureID)
    {
        List<string> segments = azureID.Split('/', StringSplitOptions.RemoveEmptyEntries).ToList();
        int providerIndex = segments.LastIndexOf("providers");
        if (providerIndex < 0 || segments.Count < providerIndex + 3)
        {
            bool isResourceGroup = segments.Count == 4 && segments[2] == "resourcegroups";
            return isResourceGroup ? "microsoft.resources/resourcegroups" : null;
        }
        // .../providers/{namespace}/{type}/{name}[/{childType}/{childName}]
        List<string> typeParts = segments
            .Skip(providerIndex + 2)
            .Where((_, index) => index % 2 == 0)
            .ToList();
        return $"{segments[providerIndex + 1]}/{string.Join('/', typeParts)}";
    }

    private static string GetObjectName(string resourceType)
    {
        return resourceType[(resourceType.IndexOf('/') + 1)..];
    }

    private static LoggedOperation Make(string objectName, bool isRemoved)
    {
        return isRemoved ? LoggedOperation.Delete(objectName) : LoggedOperation.Write(objectName);
    }

    private static List<LoggedOperation> WriteOrDelete(string objectName)
    {
        return [LoggedOperation.Write(objectName), LoggedOperation.Delete(objectName)];
    }
}
