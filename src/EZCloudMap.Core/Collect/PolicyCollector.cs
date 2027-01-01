using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class PolicyCollector
{
    private const string PoliciesQuery =
        "policyresources | where type in~ ('microsoft.authorization/policyassignments', "
        + "'microsoft.authorization/policyexemptions') | project id, name, type, properties "
        + "| order by id asc";

    private readonly IAzureReader _reader;

    public PolicyCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        AreaScan areaScan = new(ScanAreas.Policies);
        await areaScan.TryReadAsync(async () =>
        {
            List<JsonElement> policies = await _reader.SearchResourceGraphAsync(
                PoliciesQuery,
                cancellationToken
            );
            policies.ForEach(policy => builder.AddNode(MapPolicy(policy)));
        });
        await areaScan.ReadEachSubscriptionAsync(
            builder,
            async subscription =>
            {
                List<JsonElement> locks = await _reader.ListResourceManagerAsync(
                    $"{subscription.ID}/providers/Microsoft.Authorization/locks?api-version=2016-09-01",
                    cancellationToken
                );
                locks.ForEach(resourceLock => builder.AddNode(MapLock(resourceLock)));
            }
        );
        builder.AddCoverage(areaScan.GetCoverage());
    }

    private static CloudNode MapPolicy(JsonElement policy)
    {
        string policyID = CloudIDs.ForAzure(policy.GetText("id")!);
        bool isExemption = policyID.Contains("/policyexemptions/");
        CloudNode node = new(
            policyID,
            isExemption ? NodeTypes.PolicyExemption : NodeTypes.PolicyAssignment,
            policy.GetText("properties.displayName") is { Length: > 0 } displayName
                ? displayName
                : policy.GetText("name") ?? policyID,
            GetExtendedScope(policyID)
        );
        if (isExemption)
        {
            return node.With(SettingNames.Category, policy.GetText("properties.exemptionCategory"))
                .With(SettingNames.ExpiresOn, policy.GetText("properties.expiresOn"))
                .With(
                    SettingNames.PolicyName,
                    policy.GetText("properties.policyAssignmentId")?.ToLowerInvariant()
                );
        }
        return node.With(
            SettingNames.EnforcementMode,
            policy.GetText("properties.enforcementMode") ?? "Default"
        );
    }

    private static CloudNode MapLock(JsonElement resourceLock)
    {
        string lockID = CloudIDs.ForAzure(resourceLock.GetText("id")!);
        return new CloudNode(
            lockID,
            NodeTypes.ResourceLock,
            resourceLock.GetText("name") ?? lockID,
            GetExtendedScope(lockID)
        ).With(SettingNames.Level, resourceLock.GetText("properties.level"));
    }

    /// Policies and locks sit on a scope: {scope}/providers/Microsoft.Authorization/{type}/{name}.
    private static string GetExtendedScope(string extensionID)
    {
        int markerIndex = extensionID.LastIndexOf(
            "/providers/microsoft.authorization/",
            StringComparison.Ordinal
        );
        return markerIndex <= 0 ? CloudIDs.RootScope : extensionID[..markerIndex];
    }
}
