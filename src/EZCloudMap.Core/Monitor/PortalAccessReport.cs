namespace EZCloudMap.Core.Monitor;

/// Who can open the EZCloudMap site.
public class PortalAccessReport
{
    // Says why the last check could not run. The rest is then what the last good check found.
    public string? Problem { get; }

    // Null until a check has worked once. Until then, nobody knows who has access.
    public DateTimeOffset? CheckedOn { get; }

    // When false, everyone in the tenant can sign in. The site still refuses people without a role.
    public bool IsAssignmentRequired { get; }
    public List<PortalUser> Users { get; }

    public PortalAccessReport(
        string? problem,
        DateTimeOffset? checkedOn,
        bool isAssignmentRequired,
        List<PortalUser> users
    )
    {
        Problem = problem;
        CheckedOn = checkedOn;
        IsAssignmentRequired = isAssignmentRequired;
        Users = users;
    }
}

public class PortalUser
{
    public string ObjectID { get; }
    public string Name { get; }

    // Reader or Approver. Someone with both is listed twice.
    public string Role { get; }
    public string? ThroughGroup { get; }

    public PortalUser(string objectID, string name, string role, string? throughGroup)
    {
        ObjectID = objectID;
        Name = name;
        Role = role;
        ThroughGroup = throughGroup;
    }
}
