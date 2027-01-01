using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Threats;

/// The six STRIDE categories.
public enum ThreatCategory
{
    Spoofing,
    Tampering,
    Repudiation,
    InformationDisclosure,
    DenialOfService,
    ElevationOfPrivilege,
}

public static class ThreatCategories
{
    public static string GetName(ThreatCategory category)
    {
        switch (category)
        {
            case ThreatCategory.InformationDisclosure: return "Information disclosure";
            case ThreatCategory.DenialOfService: return "Denial of service";
            case ThreatCategory.ElevationOfPrivilege: return "Elevation of privilege";
            default: return category.ToString();
        }
    }
}

public enum ElementKind
{
    Actor,
    Certificate,
    Process,
    Store,
}

public class ThreatElement
{
    public string Key { get; }
    public ElementKind Kind { get; }
    public string Name { get; }
    public string Description { get; }
    public string BoundaryKey { get; }

    // The description cut into lines that fit in the box.
    public List<string> ShortLines { get; }
    public int Left { get; set; }
    public int Top { get; set; }

    public ThreatElement(string key, ElementKind kind, string name, string description, string boundaryKey)
        : this(key, kind, name, description, boundaryKey, [description]) { }

    public ThreatElement(
        string key,
        ElementKind kind,
        string name,
        string description,
        string boundaryKey,
        List<string> shortLines
    )
    {
        Key = key;
        Kind = kind;
        Name = name;
        Description = description;
        BoundaryKey = boundaryKey;
        ShortLines = shortLines;
    }
}

/// Everything inside one boundary is trusted in the same way. Flows that cross one deserve a look.
public class TrustBoundary
{
    public string Key { get; }
    public string Name { get; }
    public int Left { get; set; }
    public int Top { get; set; }
    public int Width { get; set; }
    public int Height { get; set; }

    public TrustBoundary(string key, string name)
    {
        Key = key;
        Name = name;
    }
}

public class DataFlow
{
    public int Number { get; set; }
    public string FromKey { get; }
    public string ToKey { get; }
    public string Label { get; }
    public AccessLevel Level { get; }

    // The access is only there after someone activates a role.
    public bool NeedsActivation { get; }

    public DataFlow(
        string fromKey,
        string toKey,
        string label,
        AccessLevel level,
        bool needsActivation = false
    )
    {
        FromKey = fromKey;
        ToKey = toKey;
        Label = label;
        Level = level;
        NeedsActivation = needsActivation;
    }

    public string Key
    {
        get { return $"{FromKey}>{ToKey}"; }
    }

    public bool IsFromInternet
    {
        get { return FromKey == CloudIDs.Internet; }
    }
}

public class Threat
{
    public int Number { get; set; }

    // An element, a flow, or the scope the model is about.
    public string SubjectKey { get; }
    public string SubjectName { get; }
    public ThreatCategory Category { get; }

    // Empty for a question: the scan can't know the answer, so it can't rate it either.
    public Severity? Severity { get; }
    public string Title { get; }
    public string Reason { get; }
    public string Fix { get; }

    public Threat(
        string subjectKey,
        string subjectName,
        ThreatCategory category,
        Severity? severity,
        string title,
        string reason,
        string fix
    )
    {
        SubjectKey = subjectKey;
        SubjectName = subjectName;
        Category = category;
        Severity = severity;
        Title = title;
        Reason = reason;
        Fix = fix;
    }

    public bool IsQuestion
    {
        get { return Severity == null; }
    }
}

public class ThreatModel
{
    public CloudNode Scope { get; }
    public DateTimeOffset ScannedAt { get; }
    public List<ThreatElement> Elements { get; }
    public List<TrustBoundary> Boundaries { get; }
    public List<DataFlow> Flows { get; }
    public List<Threat> Threats { get; }

    // How many items were left out to keep the diagram readable.
    public int HiddenCount { get; }

    // What the scan couldn't read and this model needs. Anything from there can be missing.
    public List<string> UnreadAreas { get; }

    public ThreatModel(
        CloudNode scope,
        DateTimeOffset scannedAt,
        List<ThreatElement> elements,
        List<TrustBoundary> boundaries,
        List<DataFlow> flows,
        List<Threat> threats,
        int hiddenCount,
        List<string> unreadAreas
    )
    {
        Scope = scope;
        ScannedAt = scannedAt;
        Elements = elements;
        Boundaries = boundaries;
        Flows = flows;
        Threats = threats;
        HiddenCount = hiddenCount;
        UnreadAreas = unreadAreas;
    }

    /// Empty when everything this model needs was read.
    public string DescribeUnread()
    {
        return UnreadAreas.Count == 0
            ? ""
            : $"This model is incomplete. These areas couldn’t be read in full: {string.Join(", ", UnreadAreas)}. People, flows and threats may be missing.";
    }

    public string DescribeNoFlows()
    {
        if (UnreadAreas.Count > 0)
        {
            return "No flows to show, but not everything was read. Someone may still reach the data in here.";
        }
        return HiddenCount == 0
            ? "The scan found nobody outside that can reach the data in here."
            : $"No flows to show, but {HiddenCount} items are not drawn. Someone may still reach the data in those.";
    }

    public string DescribeNoThreats()
    {
        return UnreadAreas.Count == 0
            ? "Nothing found here."
            : "Nothing to show here, but not everything was read.";
    }

    public ThreatElement GetElement(string key)
    {
        return Elements.First(element => element.Key == key);
    }
}
