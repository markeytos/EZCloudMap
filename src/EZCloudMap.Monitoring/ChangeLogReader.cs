using System.Globalization;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Monitoring;

/// Reads the two logs that Microsoft keeps for every tenant, whether or not anyone collects them.
public class ChangeLogReader
{
    private const string ManagementGroupPrefix = "/providers/microsoft.management/managementgroups/";
    private const string EventFields =
        "caller,correlationId,eventTimestamp,operationName,properties,resourceId,status";

    // The category for users also holds every edit of every user, so ask for the few that matter.
    private const string WantedAudits =
        "category eq 'RoleManagement' or category eq 'GroupManagement' or category eq 'ApplicationManagement' or category eq 'Policy'"
        + " or activityDisplayName eq 'Enable account' or activityDisplayName eq 'Disable account' or activityDisplayName eq 'Restore user' or activityDisplayName eq 'Delete user'";
    private const string UnnamedActor = "an unnamed caller";

    private readonly IAzureReader _reader;

    public ChangeLogReader(IAzureReader reader)
    {
        _reader = reader;
    }

    /// Each subscription and management group has its own activity log, and the tenant has one too.
    public static string GetActivityLogScope(string azureID)
    {
        if (azureID.StartsWith(ManagementGroupPrefix, StringComparison.Ordinal))
        {
            return ManagementGroupPrefix + azureID[ManagementGroupPrefix.Length..].Split('/')[0];
        }
        string? subscriptionID = CloudIDs.GetSubscriptionID(azureID);
        return subscriptionID == null ? "" : CloudIDs.ForSubscription(subscriptionID);
    }

    public async Task<List<LogEntry>> ReadActivityLogAsync(
        string logScope,
        DateTimeOffset since,
        DateTimeOffset until,
        CancellationToken cancellationToken
    )
    {
        string filter = Uri.EscapeDataString(
            $"eventTimestamp ge '{ToText(since)}' and eventTimestamp le '{ToText(until)}'"
        );
        // Management group logs only exist in this version, and it knows no field selection.
        string version = logScope.StartsWith(ManagementGroupPrefix, StringComparison.Ordinal)
            ? "2017-03-01-preview"
            : $"2015-04-01&$select={EventFields}";
        List<JsonElement> events = await _reader.ListResourceManagerAsync(
            $"{logScope}/providers/Microsoft.Insights/eventtypes/management/values?api-version={version}&$filter={filter}",
            cancellationToken
        );
        // One action writes several events: started, accepted, succeeded. The first holds what was
        // asked for, the last how it ended.
        return events
            .GroupBy(logEvent =>
                string.Join(
                    '|',
                    logEvent.GetText("correlationId"),
                    logEvent.GetText("operationName.value")?.ToLowerInvariant(),
                    logEvent.GetText("resourceId")?.ToLowerInvariant()
                )
            )
            .Select(action => action.ToList())
            .Where(IsDone)
            .Select(MakeAzureEntry)
            .ToList();
    }

    public async Task<List<LogEntry>> ReadAuditLogAsync(
        DateTimeOffset since,
        DateTimeOffset until,
        CancellationToken cancellationToken
    )
    {
        string filter = Uri.EscapeDataString(
            $"activityDateTime ge {ToText(since)} and activityDateTime le {ToText(until)} and ({WantedAudits})"
        );
        List<JsonElement> audits = await _reader.ListGraphAsync(
            $"/v1.0/auditLogs/directoryAudits?$filter={filter}&$top=999",
            cancellationToken
        );
        return audits
            .Where(audit => audit.GetText("result") == "success")
            .Select(MakeEntraEntry)
            .ToList();
    }

    private static bool IsDone(List<JsonElement> events)
    {
        List<string?> states = events.Select(logEvent => logEvent.GetText("status.value")).ToList();
        return !states.Contains("Failed") && (states.Contains("Succeeded") || states.Contains("Accepted"));
    }

    private static LogEntry MakeAzureEntry(List<JsonElement> events)
    {
        List<JsonElement> sources = [.. events];
        foreach (JsonElement logEvent in events)
        {
            JsonElement? requestBody = ParseJson(logEvent.GetText("properties.requestbody"));
            if (requestBody != null)
            {
                sources.Add(requestBody.Value);
            }
        }
        string? FindText(string path)
        {
            return sources
                .Select(source => source.GetText(path))
                .FirstOrDefault(text => !string.IsNullOrEmpty(text));
        }
        string actorID = FindText("caller") ?? UnnamedActor;
        return new LogEntry(
            actorID,
            actorID.Contains('@') ? actorID : null,
            events.Max(logEvent => ReadTime(logEvent, "eventTimestamp")),
            FindText("operationName.value")?.ToLowerInvariant() ?? "",
            CloudIDs.ForAzure(FindText("resourceId") ?? "/"),
            // A new assignment names these in the request, a deleted one in the event itself.
            ToPlainID(FindText("properties.principalId")),
            ToPlainID(FindText("properties.roleDefinitionId"))
        );
    }

    private static LogEntry MakeEntraEntry(JsonElement audit)
    {
        string actorPath = string.IsNullOrEmpty(audit.GetText("initiatedBy.user.id"))
            ? "initiatedBy.app"
            : "initiatedBy.user";
        string? actorName =
            audit.GetText($"{actorPath}.userPrincipalName") ?? audit.GetText($"{actorPath}.displayName");
        string? actorID =
            audit.GetText($"{actorPath}.id") ?? audit.GetText($"{actorPath}.servicePrincipalId");
        List<JsonElement> targets = audit.GetItems("targetResources");
        List<JsonElement> properties = targets
            .SelectMany(target => target.GetItems("modifiedProperties"))
            .ToList();
        return new LogEntry(
            string.IsNullOrEmpty(actorID) ? actorName ?? UnnamedActor : actorID,
            string.IsNullOrEmpty(actorName) ? null : actorName,
            ReadTime(audit, "activityDateTime"),
            audit.GetText("activityDisplayName") ?? "",
            targetIDs: JoinTexts(targets, "id"),
            oldValues: JoinTexts(properties, "oldValue"),
            newValues: JoinTexts(properties, "newValue")
        );
    }

    private static string JoinTexts(List<JsonElement> elements, string propertyName)
    {
        return string
            .Join('\n', elements.Select(element => element.GetText(propertyName)))
            .ToLowerInvariant();
    }

    private static JsonElement? ParseJson(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return null;
        }
        try
        {
            using JsonDocument document = JsonDocument.Parse(text);
            return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            // Azure cuts long request bodies short. Without it, the event just matches less.
            return null;
        }
    }

    /// The log writes the same ID with and without dashes, and sometimes as the end of a path.
    private static string? ToPlainID(string? loggedID)
    {
        bool isID = Guid.TryParse(loggedID?.Split('/').Last(), out Guid plainID);
        return isID ? plainID.ToString() : loggedID?.Split('/').Last().ToLowerInvariant();
    }

    private static DateTimeOffset ReadTime(JsonElement logEntry, string propertyName)
    {
        return DateTimeOffset.Parse(
            logEntry.GetText(propertyName)!,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal
        );
    }

    private static string ToText(DateTimeOffset time)
    {
        return time.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
    }
}
