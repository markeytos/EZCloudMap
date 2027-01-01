using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// The kind of event, used to work out which log and which Sentinel rule should have caught it.
public enum ChangeTopic
{
    AzureRole,
    NetworkRule,
    DataAccess,
    Logging,
    SentinelRule,
    Policy,
    Resource,
    EntraRole,
    GroupMember,
    AppCredential,
    AppPermission,
    Defender,
}

public class TenantChange
{
    public string Key { get; }
    public Severity Severity { get; }
    public ChangeTopic Topic { get; }
    public string Title { get; }
    public string Detail { get; }
    public string NodeID { get; }

    public ScanPlace Place { get; }

    public TenantChange(
        string key,
        Severity severity,
        ChangeTopic topic,
        string title,
        string detail,
        string nodeID,
        ScanPlace place
    )
    {
        Key = key;
        Severity = severity;
        Topic = topic;
        Title = title;
        Detail = detail;
        NodeID = nodeID;
        Place = place;
    }
}
