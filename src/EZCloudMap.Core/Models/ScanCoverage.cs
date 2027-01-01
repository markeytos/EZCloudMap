using System.Text.Json.Serialization;

namespace EZCloudMap.Core.Models;

public class ScanCoverage
{
    public const string Complete = "complete";
    public const string Partial = "partial";
    public const string Denied = "denied";
    public const string Failed = "failed";

    public string Area { get; }
    public string State { get; }
    public string Detail { get; }

    // Node IDs whose own read failed while the rest of the area was read. Empty when an
    // incomplete area can't be trusted at all.
    public List<string> UnreadItems { get; }

    [JsonConstructor]
    public ScanCoverage(string area, string state, string detail, List<string>? unreadItems)
    {
        Area = area;
        State = state;
        Detail = detail;
        UnreadItems = unreadItems ?? [];
    }

    public ScanCoverage(string area, string state, string detail)
        : this(area, state, detail, null) { }

    public bool HasOnlyItemGaps()
    {
        return State == Partial && UnreadItems.Count > 0;
    }

    /// Whether this hides something that the earlier gaps didn't. More items can go missing in an area
    /// that already had a gap.
    public bool IsNewGap(List<ScanCoverage> earlierGaps)
    {
        ScanCoverage? earlierGap = earlierGaps.Find(gap => gap.Area == Area);
        if (earlierGap == null || (earlierGap.State == Partial && State != Partial))
        {
            return true;
        }
        return earlierGap.HasOnlyItemGaps()
            && (!HasOnlyItemGaps() || UnreadItems.Except(earlierGap.UnreadItems).Any());
    }

    /// Without an item, this asks about something that only a complete read can vouch for.
    public bool Covers(string? itemID)
    {
        if (State == Complete)
        {
            return true;
        }
        return itemID != null && HasOnlyItemGaps() && !UnreadItems.Contains(itemID);
    }
}

public static class ScanAreas
{
    public const string Resources = "Azure resources";
    public const string AzureRoles = "Azure roles";
    public const string EligibleRoles = "Eligible Azure roles";
    public const string Policies = "Policies and locks";
    public const string Logging = "Logging settings";
    public const string EntraLogging = "Entra log settings";
    public const string Defender = "Defender plans";
    public const string Sentinel = "Sentinel rules";
    public const string LogTables = "Log arrival";
    public const string Apps = "Entra apps and certificates";
    public const string Principals = "Entra users and groups";
    public const string DirectoryRoles = "Entra roles";
    public const string EligibleDirectoryRoles = "Eligible Entra roles";
    public const string ConditionalAccess = "Conditional Access";
}
