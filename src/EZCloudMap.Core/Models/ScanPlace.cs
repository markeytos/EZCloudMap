namespace EZCloudMap.Core.Models;

/// Where a scan reads something, and so what has to work to know whether it is still there.
public class ScanPlace
{
    public string Area { get; }

    // Null when only a complete read of the area can tell.
    public string? ItemID { get; }

    public ScanPlace(string area, string? itemID)
    {
        Area = area;
        ItemID = itemID;
    }

    public bool WasReadBy(Snapshot snapshot)
    {
        // All resources come from one list, with their connections. An unread resource is on that list
        // too, and only misses its firewall or its federated credentials.
        if (Area == ScanAreas.Resources && ItemID == null)
        {
            ScanCoverage? resources = snapshot.Coverage.Find(coverage => coverage.Area == Area);
            return resources?.State == ScanCoverage.Complete || resources?.HasOnlyItemGaps() == true;
        }
        bool isAboveSubscriptions =
            Area is (ScanAreas.AzureRoles or ScanAreas.EligibleRoles)
            && ItemID != null
            && CloudIDs.GetSubscriptionID(ItemID) == null;
        if (isAboveSubscriptions)
        {
            return WasReadFromBelow(snapshot, ItemID!);
        }
        // Groups are found through other groups, so a gap in one can hide that another exists.
        bool mayBeHidden =
            Area == ScanAreas.Principals
            && ItemID != null
            && !snapshot.HasNode(ItemID);
        string? vouchedItemID = mayBeHidden ? null : ItemID;
        return snapshot.Coverage.Any(coverage => coverage.Area == Area && coverage.Covers(vouchedItemID));
    }

    /// Every subscription also lists the roles it inherits, so one that was read is enough to know the
    /// roles on everything above it.
    private bool WasReadFromBelow(Snapshot snapshot, string scopeID)
    {
        ScanCoverage? roles = snapshot.Coverage.Find(coverage => coverage.Area == Area);
        if (roles?.HasOnlyItemGaps() != true)
        {
            return roles?.State == ScanCoverage.Complete;
        }
        Dictionary<string, string?> parentIDs = snapshot
            .Nodes.Where(node => node.Type is NodeTypes.Subscription or NodeTypes.ManagementGroup)
            .DistinctBy(node => node.ID)
            .ToDictionary(node => node.ID, node => node.ParentID);
        return snapshot
            .Nodes.Where(node => node.Type == NodeTypes.Subscription && roles.Covers(node.ID))
            .Any(subscription => scopeID == CloudIDs.RootScope || IsUnder(subscription.ID, scopeID, parentIDs));
    }

    private static bool IsUnder(string scopeID, string wantedID, Dictionary<string, string?> parentIDs)
    {
        // Bounded by the number of scopes, so a broken file with a circle in it can't hang a scan.
        string? currentID = scopeID;
        for (int step = 0; step <= parentIDs.Count && currentID != null; step++)
        {
            if (currentID == wantedID)
            {
                return true;
            }
            currentID = parentIDs.GetValueOrDefault(currentID);
        }
        return false;
    }
}
