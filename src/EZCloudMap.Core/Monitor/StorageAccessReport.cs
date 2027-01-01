namespace EZCloudMap.Core.Monitor;

/// Who can get past EZCloudMap and open its own storage directly.
public class StorageAccessReport
{
    // Says why the lists may be incomplete. Null when everything needed was scanned.
    public string? Problem { get; }
    public List<StorageAccessHolder> Readers { get; }

    // Can't read anything now, but could give themselves access.
    public List<StorageAccessHolder> PossibleReaders { get; }
    public List<StorageAccessHolder> KeyUsers { get; }

    public StorageAccessReport(
        string? problem,
        List<StorageAccessHolder> readers,
        List<StorageAccessHolder> possibleReaders,
        List<StorageAccessHolder> keyUsers
    )
    {
        Problem = problem;
        Readers = readers;
        PossibleReaders = possibleReaders;
        KeyUsers = keyUsers;
    }
}

public class StorageAccessHolder
{
    // Stays the same for as long as this access exists.
    public string Key { get; }
    public string Name { get; }
    public string Role { get; }
    public string Scope { get; }
    public string? ThroughGroup { get; }
    public bool IsEligible { get; }

    // Null when the vault wasn't scanned, so nobody can tell.
    public bool? CanUseKey { get; }

    // One sentence, ready to show.
    public string Explanation { get; }

    public StorageAccessHolder(
        string key,
        string name,
        string role,
        string scope,
        string? throughGroup,
        bool isEligible,
        bool? canUseKey,
        string explanation
    )
    {
        Key = key;
        Name = name;
        Role = role;
        Scope = scope;
        ThroughGroup = throughGroup;
        IsEligible = isEligible;
        CanUseKey = canUseKey;
        Explanation = explanation;
    }
}
