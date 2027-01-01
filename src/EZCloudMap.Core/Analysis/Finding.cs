namespace EZCloudMap.Core.Analysis;

public enum Severity
{
    Low,
    Medium,
    High,
    Critical,
}

public static class FindingAreas
{
    public const string Access = "Access";
    public const string Network = "Network";
    public const string Data = "Data services";
    public const string Apps = "Apps and certificates";
    public const string Management = "Management";
    public const string Paths = "Paths";
}

public class Finding
{
    // Stays the same between scans, so that an accepted finding stays accepted.
    public string Key { get; }
    public string Area { get; }
    public Severity Severity { get; }
    public string Title { get; }
    public string Reason { get; }
    public string Fix { get; }
    public string NodeID { get; }

    // What the finding is about when its own ID isn't a node, the best one to show it on first. For a
    // role: who has it, then where.
    public List<string> RelatedIDs { get; }

    public Finding(
        string checkID,
        string area,
        Severity severity,
        string title,
        string reason,
        string fix,
        string nodeID,
        List<string>? relatedIDs = null
    )
    {
        Key = $"{checkID}:{nodeID}";
        Area = area;
        Severity = severity;
        Title = title;
        Reason = reason;
        Fix = fix;
        NodeID = nodeID;
        RelatedIDs = relatedIDs ?? [nodeID];
    }
}
