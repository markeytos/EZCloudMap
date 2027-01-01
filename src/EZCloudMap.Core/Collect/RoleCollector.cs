using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class RoleCollector
{
    private const string AssignmentsQuery =
        "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' "
        + "| project id, properties | order by id asc";
    private const string DefinitionsQuery =
        "authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' "
        + "| project id, name, properties | order by id asc";

    private readonly IAzureReader _reader;

    public RoleCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        AreaScan rolesScan = new(ScanAreas.AzureRoles);
        await rolesScan.TryReadAsync(async () =>
        {
            List<JsonElement> definitions = await _reader.SearchResourceGraphAsync(
                DefinitionsQuery,
                cancellationToken
            );
            if (definitions.Count == 0)
            {
                rolesScan.AddNote("Azure returned no role definitions, but every tenant has them.");
            }
            AddDefinitions(builder, definitions);
        });
        await rolesScan.TryReadAsync(async () =>
            AddAssignments(
                builder,
                await _reader.SearchResourceGraphAsync(AssignmentsQuery, cancellationToken),
                CloudEdge.ActiveState
            )
        );
        // Resource Manager also returns what a subscription inherits, including the root scope,
        // which Resource Graph isn't documented to cover.
        await rolesScan.ReadEachSubscriptionAsync(
            builder,
            async subscription =>
                AddAssignments(
                    builder,
                    await _reader.ListResourceManagerAsync(
                        $"{subscription.ID}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01",
                        cancellationToken
                    ),
                    CloudEdge.ActiveState
                )
        );
        if (builder.GetEdges().All(edge => edge.Kind != EdgeKinds.Role))
        {
            // The scanner itself needs a role to read anything, so there is always at least one.
            rolesScan.AddNote("Azure returned no role assignments, but every tenant has them.");
        }
        builder.AddCoverage(rolesScan.GetCoverage());

        AreaScan eligibleScan = new(ScanAreas.EligibleRoles);
        await eligibleScan.ReadEachSubscriptionAsync(
            builder,
            async subscription =>
                AddAssignments(
                    builder,
                    await _reader.ListResourceManagerAsync(
                        $"{subscription.ID}/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01",
                        cancellationToken
                    ),
                    CloudEdge.EligibleState
                )
        );
        builder.AddCoverage(eligibleScan.GetCoverage());
    }

    private static string GetDefinitionID(string roleDefinitionPath)
    {
        // The same role has a different path in every subscription, but always the same last segment.
        return "role:" + roleDefinitionPath.Split('/').Last().ToLowerInvariant();
    }

    private static void AddDefinitions(SnapshotBuilder builder, List<JsonElement> rows)
    {
        foreach (JsonElement row in rows)
        {
            List<JsonElement> permissions = row.GetItems("properties.permissions");
            bool isCustom = string.Equals(
                row.GetText("properties.type"),
                "CustomRole",
                StringComparison.OrdinalIgnoreCase
            );
            builder.AddNode(
                new CloudNode(
                    GetDefinitionID(row.GetText("id")!),
                    NodeTypes.RoleDefinition,
                    row.GetText("properties.roleName") ?? "Unknown role"
                )
                    .With(SettingNames.CustomRole, isCustom ? "true" : "false")
                    .With(SettingNames.Condition, FindCondition(permissions))
                    .WithList(SettingNames.Actions, GetActions(permissions, "actions"))
                    .WithList(SettingNames.NotActions, GetActions(permissions, "notActions"))
                    .WithList(SettingNames.DataActions, GetActions(permissions, "dataActions"))
                    .WithList(SettingNames.NotDataActions, GetActions(permissions, "notDataActions"))
            );
        }
    }

    /// Only counts when every entry that can give out roles is limited by it, because an entry
    /// without a condition applies in full.
    private static string? FindCondition(List<JsonElement> permissions)
    {
        List<JsonElement> roleGivers = permissions.Where(CanAssignRoles).ToList();
        List<string> conditions = (roleGivers.Count > 0 ? roleGivers : permissions)
            .Select(permission => permission.GetText("condition") ?? "")
            .Distinct()
            .ToList();
        return conditions.Contains("") ? null : string.Join(" OR ", conditions);
    }

    private static bool CanAssignRoles(JsonElement permission)
    {
        CloudNode singleEntry = new CloudNode("", NodeTypes.RoleDefinition, "")
            .WithList(SettingNames.Actions, GetActions([permission], "actions"))
            .WithList(SettingNames.NotActions, GetActions([permission], "notActions"));
        return RolePower.AllowsAction(singleEntry, RolePower.AssignRoles);
    }

    private static List<string> GetActions(List<JsonElement> permissions, string actionKind)
    {
        return permissions
            .SelectMany(permission => permission.GetTexts(actionKind))
            .Select(action => action.ToLowerInvariant())
            .Distinct()
            .ToList();
    }

    private static void AddAssignments(
        SnapshotBuilder builder,
        List<JsonElement> assignments,
        string assignmentState
    )
    {
        foreach (JsonElement assignment in assignments)
        {
            string principalID = CloudIDs.ForEntra(assignment.GetText("properties.principalId")!);
            string scopeID = CloudIDs.ForAzure(assignment.GetText("properties.scope") ?? "/");
            string definitionID = GetDefinitionID(
                assignment.GetText("properties.roleDefinitionId")!
            );
            CloudNode? roleDefinition = builder.FindNode(definitionID);
            builder.AddNodeIfMissing(MakePrincipal(principalID, assignment));
            builder.AddNodeIfMissing(MakeMissingScope(scopeID));
            builder.AddEdge(
                new CloudEdge(
                    principalID,
                    scopeID,
                    EdgeKinds.Role,
                    roleDefinition?.Name ?? "Unknown role",
                    assignmentState,
                    null
                )
                    .With(SettingNames.RoleDefinitionID, definitionID)
                    .With(SettingNames.Condition, assignment.GetText("properties.condition"))
                    .With(
                        SettingNames.CreatedOn,
                        ToRoundTripDate(assignment.GetText("properties.createdOn"))
                    )
            );
        }
    }

    private static string? ToRoundTripDate(string? dateText)
    {
        bool isDate = DateTimeOffset.TryParse(
            dateText,
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal,
            out DateTimeOffset date
        );
        return isDate ? date.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") : null;
    }

    private static CloudNode MakePrincipal(string principalID, JsonElement assignment)
    {
        string? azurePrincipalType = assignment.GetText("properties.principalType");
        if (azurePrincipalType == "ForeignGroup")
        {
            // This tenant's directory doesn't know groups of a cloud partner, but their access is live.
            return new CloudNode(
                principalID,
                NodeTypes.Group,
                "Partner group from another tenant"
            ).With(SettingNames.State, EntraCollector.ForeignState);
        }
        string principalType = azurePrincipalType switch
        {
            "User" => NodeTypes.User,
            "Group" => NodeTypes.Group,
            "ServicePrincipal" => NodeTypes.App,
            _ => NodeTypes.UnknownPrincipal,
        };
        return new CloudNode(principalID, principalType, principalID.Split(':').Last());
    }

    private static CloudNode MakeMissingScope(string scopeID)
    {
        string scopeType = NodeTypes.Resource;
        if (scopeID == CloudIDs.RootScope)
        {
            scopeType = NodeTypes.RootScope;
        }
        else if (scopeID.StartsWith("/providers/microsoft.management/managementgroups/"))
        {
            scopeType = NodeTypes.ManagementGroup;
        }
        return new CloudNode(
            scopeID,
            scopeType,
            scopeID.Split('/').Last() is { Length: > 0 } scopeName ? scopeName : "Tenant root",
            CloudIDs.GetContainer(scopeID)
        );
    }
}
