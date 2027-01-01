namespace EZCloudMap.Monitoring;

/// One change as Azure's activity log or Entra's audit log recorded it. IDs are lower case, ready to
/// compare.
public class LogEntry
{
    public string ActorID { get; }

    // Missing for an app in the activity log, which only gives its ID.
    public string? ActorName { get; }
    public DateTimeOffset LoggedOn { get; }

    // For Azure such as ".../write", for Entra such as "Add member to group".
    public string Operation { get; }
    public string ResourceID { get; }
    public string? PrincipalID { get; }
    public string? RoleID { get; }
    public string TargetIDs { get; }
    public string OldValues { get; }
    public string NewValues { get; }

    public LogEntry(
        string actorID,
        string? actorName,
        DateTimeOffset loggedOn,
        string operation,
        string resourceID = "",
        string? principalID = null,
        string? roleID = null,
        string targetIDs = "",
        string oldValues = "",
        string newValues = ""
    )
    {
        ActorID = actorID;
        ActorName = actorName;
        LoggedOn = loggedOn;
        Operation = operation;
        ResourceID = resourceID;
        PrincipalID = principalID;
        RoleID = roleID;
        TargetIDs = targetIDs;
        OldValues = oldValues;
        NewValues = newValues;
    }
}
