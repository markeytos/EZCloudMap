using System.Net;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class LoggingCollector
{
    private const string DiagnosticsVersion = "2021-05-01-preview";

    private readonly IAzureReader _reader;

    public LoggingCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        AreaScan loggingScan = new(ScanAreas.Logging);
        await loggingScan.ReadEachSubscriptionAsync(
            builder,
            subscription => AddDiagnosticSettingsAsync(builder, subscription, cancellationToken)
        );
        await loggingScan.ReadEachAsync(
            ResourceTypes.NeedsAccessLog.SelectMany(builder.GetResources).ToList(),
            resource => AddDiagnosticSettingsAsync(builder, resource, cancellationToken)
        );
        builder.AddCoverage(loggingScan.GetCoverage());

        // Entra audit and sign-in logs are sent by a setting on the tenant, not on a subscription.
        // Reader on the subscriptions isn't enough to see it, so it has an area of its own.
        AreaScan entraLoggingScan = new(ScanAreas.EntraLogging);
        await entraLoggingScan.TryReadAsync(async () =>
        {
            List<JsonElement> entraSettings = await _reader.ListResourceManagerAsync(
                "/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01",
                cancellationToken
            );
            CloudNode entraTenant = new(CloudIDs.RootScope, NodeTypes.RootScope, "Tenant root");
            entraSettings.ForEach(entraSetting =>
                builder.AddNode(MapDiagnosticSetting(entraTenant, entraSetting))
            );
        });
        builder.AddCoverage(entraLoggingScan.GetCoverage());

        AreaScan defenderScan = new(ScanAreas.Defender);
        await defenderScan.ReadEachSubscriptionAsync(
            builder,
            async subscription =>
            {
                List<JsonElement> plans;
                try
                {
                    plans = await _reader.ListResourceManagerAsync(
                        $"{subscription.ID}/providers/Microsoft.Security/pricings?api-version=2024-01-01",
                        cancellationToken
                    );
                }
                catch (AzureReadException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
                {
                    // Azure answers 404 when Defender was never set up, which means every plan is off.
                    plans = [];
                }
                plans.ForEach(plan =>
                    builder.AddNode(
                        new CloudNode(
                            $"{subscription.ID}/defender/{plan.GetText("name")!.ToLowerInvariant()}",
                            NodeTypes.DefenderPlan,
                            plan.GetText("name")!,
                            subscription.ID
                        ).With(SettingNames.Tier, plan.GetText("properties.pricingTier"))
                    )
                );
            }
        );
        builder.AddCoverage(defenderScan.GetCoverage());
    }

    private async Task AddDiagnosticSettingsAsync(
        SnapshotBuilder builder,
        CloudNode loggedNode,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> diagnosticSettings = await _reader.ListResourceManagerAsync(
            $"{loggedNode.ID}/providers/Microsoft.Insights/diagnosticSettings?api-version={DiagnosticsVersion}",
            cancellationToken
        );
        diagnosticSettings.ForEach(diagnosticSetting =>
            builder.AddNode(MapDiagnosticSetting(loggedNode, diagnosticSetting))
        );
    }

    private static CloudNode MapDiagnosticSetting(CloudNode loggedNode, JsonElement diagnosticSetting)
    {
        string settingName = diagnosticSetting.GetText("name") ?? "setting";
        List<string> enabledCategories = diagnosticSetting
            .GetItems("properties.logs")
            .Where(log => log.GetText("enabled") == "true")
            .Select(log => log.GetText("category") ?? log.GetText("categoryGroup") ?? "")
            .Where(category => category != "")
            .ToList();
        return new CloudNode(
            $"{loggedNode.ID.TrimEnd('/')}/diagnostic-setting/{settingName.ToLowerInvariant()}",
            NodeTypes.DiagnosticSetting,
            settingName,
            loggedNode.ID
        )
            .With(
                SettingNames.WorkspaceID,
                diagnosticSetting.GetText("properties.workspaceId")?.ToLowerInvariant()
            )
            .WithList(SettingNames.Categories, enabledCategories);
    }
}
