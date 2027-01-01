using System.Globalization;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class SentinelCollector
{
    // The stable version leaves near-real-time rules out without any error, so a preview version
    // is the only way to see every rule.
    private const string SentinelVersion = "2025-07-01-preview";
    private const string SentinelSolutionPrefix = "securityinsights";
    private const string LogArrivalQuery =
        "Usage | where TimeGenerated > ago(30d) | summarize max(TimeGenerated) by DataType";

    private readonly IAzureReader _reader;
    private readonly DateTimeOffset _scannedAt;

    public SentinelCollector(IAzureReader reader, DateTimeOffset scannedAt)
    {
        _reader = reader;
        _scannedAt = scannedAt;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        List<CloudNode> workspaces = FindSentinelWorkspaces(builder);
        workspaces.ForEach(workspace => workspace.With(SettingNames.SentinelEnabled, "true"));

        AreaScan rulesScan = new(ScanAreas.Sentinel);
        AreaScan arrivalScan = new(ScanAreas.LogTables);
        ScanCoverage? resourceCoverage = builder.FindCoverage(ScanAreas.Resources);
        bool canMissWorkspaces =
            resourceCoverage?.State != ScanCoverage.Complete
            && resourceCoverage?.HasOnlyItemGaps() != true;
        if (canMissWorkspaces)
        {
            string note = "Not every resource could be read, so a Sentinel workspace may be missing.";
            rulesScan.AddNote(note);
            arrivalScan.AddNote(note);
        }
        await rulesScan.ReadEachAsync(
            workspaces,
            async workspace =>
            {
                string sentinelPath = $"{workspace.ID}/providers/Microsoft.SecurityInsights";
                List<JsonElement> rules = await _reader.ListResourceManagerAsync(
                    $"{sentinelPath}/alertRules?api-version={SentinelVersion}",
                    cancellationToken
                );
                rules.ForEach(rule => builder.AddNode(MapRule(workspace, rule)));
                List<JsonElement> automations = await _reader.ListResourceManagerAsync(
                    $"{sentinelPath}/automationRules?api-version={SentinelVersion}",
                    cancellationToken
                );
                automations.ForEach(automation =>
                    builder.AddNode(MapAutomation(workspace, automation))
                );
            }
        );
        builder.AddCoverage(rulesScan.GetCoverage());

        await arrivalScan.ReadEachAsync(
            workspaces.Where(workspace => workspace.GetSetting(SettingNames.WorkspaceID) != null).ToList(),
            async workspace =>
            {
                List<JsonElement> tableRows = await _reader.QueryLogsAsync(
                    workspace.GetSetting(SettingNames.WorkspaceID)!,
                    LogArrivalQuery,
                    cancellationToken
                );
                tableRows.ForEach(tableRow =>
                    builder.AddNode(
                        new CloudNode(
                            $"{workspace.ID}/table/{tableRow[0].GetString()!.ToLowerInvariant()}",
                            NodeTypes.LogTable,
                            tableRow[0].GetString()!,
                            workspace.ID
                        ).With(SettingNames.LastRow, tableRow[1].GetString())
                    )
                );
            }
        );
        builder.AddCoverage(arrivalScan.GetCoverage());
    }

    private static List<CloudNode> FindSentinelWorkspaces(SnapshotBuilder builder)
    {
        // Turning on Sentinel adds a solution named SecurityInsights({workspace name}). Workspaces in
        // other resource groups can have the same name, so only the ID tells which one is meant.
        HashSet<string?> sentinelWorkspaceIDs = builder
            .GetResources(ResourceTypes.Solution)
            .Where(solution => solution.ID.Split('/').Last().StartsWith(SentinelSolutionPrefix))
            .Select(solution => solution.GetSetting(SettingNames.WorkspaceID))
            .ToHashSet();
        return builder
            .GetResources(ResourceTypes.LogWorkspace)
            .Where(workspace => sentinelWorkspaceIDs.Contains(workspace.ID))
            .ToList();
    }

    private static CloudNode MapRule(CloudNode workspace, JsonElement rule)
    {
        string ruleName = rule.GetText("name")!;
        return new CloudNode(
            $"{workspace.ID}/sentinel-rule/{ruleName.ToLowerInvariant()}",
            NodeTypes.SentinelRule,
            rule.GetText("properties.displayName") ?? ruleName,
            workspace.ID
        )
            .With(SettingNames.Kind, rule.GetText("kind"))
            .With(SettingNames.Enabled, rule.GetText("properties.enabled"))
            .With(SettingNames.Severity, rule.GetText("properties.severity"))
            .With(SettingNames.Query, rule.GetText("properties.query"))
            .With(SettingNames.Frequency, rule.GetText("properties.queryFrequency"))
            .With(
                SettingNames.Threshold,
                rule.GetText("properties.triggerThreshold") is { } threshold
                    ? $"{rule.GetText("properties.triggerOperator")} {threshold}"
                    : null
            );
    }

    private CloudNode MapAutomation(CloudNode workspace, JsonElement automation)
    {
        string automationName = automation.GetText("name")!;
        bool closesIncidents = automation
            .GetItems("properties.actions")
            .Any(action => action.GetText("actionConfiguration.status") == "Closed");
        bool hasExpired =
            DateTimeOffset.TryParse(
                automation.GetText("properties.triggeringLogic.expirationTimeUtc"),
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out DateTimeOffset expiresOn
            )
            && expiresOn <= _scannedAt;
        return new CloudNode(
            $"{workspace.ID}/sentinel-automation/{automationName.ToLowerInvariant()}",
            NodeTypes.SentinelAutomation,
            automation.GetText("properties.displayName") ?? automationName,
            workspace.ID
        )
            .With(
                SettingNames.Enabled,
                hasExpired ? "false" : automation.GetText("properties.triggeringLogic.isEnabled")
            )
            .With(SettingNames.ClosesIncidents, closesIncidents ? "true" : "false");
    }
}
