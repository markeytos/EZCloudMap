namespace EZCloudMap.Core.Models;

public static class NodeTypes
{
    public const string Internet = "internet";
    public const string Tenant = "tenant";
    public const string RootScope = "rootScope";
    public const string ManagementGroup = "managementGroup";
    public const string Subscription = "subscription";
    public const string ResourceGroup = "resourceGroup";
    public const string Resource = "resource";
    public const string User = "user";
    public const string Group = "group";
    public const string App = "app";
    public const string ManagedIdentity = "managedIdentity";
    public const string UnknownPrincipal = "unknownPrincipal";
    public const string RoleDefinition = "roleDefinition";
    public const string DirectoryRole = "directoryRole";
    public const string GraphPermission = "graphPermission";
    public const string Credential = "credential";
    public const string PolicyAssignment = "policyAssignment";
    public const string PolicyExemption = "policyExemption";
    public const string ResourceLock = "lock";
    public const string DiagnosticSetting = "diagnosticSetting";
    public const string DefenderPlan = "defenderPlan";
    public const string SentinelRule = "sentinelRule";
    public const string SentinelAutomation = "sentinelAutomation";
    public const string LogTable = "logTable";
    public const string ConditionalAccess = "conditionalAccess";

    public static bool IsPrincipal(string nodeType)
    {
        return nodeType is User or Group or App or ManagedIdentity or UnknownPrincipal;
    }

    public static bool IsScope(string nodeType)
    {
        return nodeType is RootScope or ManagementGroup or Subscription or ResourceGroup or Resource;
    }
}
