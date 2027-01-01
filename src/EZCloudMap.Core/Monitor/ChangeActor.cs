namespace EZCloudMap.Core.Monitor;

public static class ActorStates
{
    public const string Found = "found";
    public const string Several = "several";
    public const string Unknown = "unknown";
}

/// Who made a change, as far as Azure's and Entra's own logs can tell.
public class ChangeActor
{
    public string ChangeKey { get; }
    public string State { get; }

    // One name when found, every candidate when several fit, empty when unknown.
    public List<string> Names { get; }
    public DateTimeOffset? ChangedOn { get; }

    // One sentence, ready to show.
    public string Summary { get; }

    public ChangeActor(
        string changeKey,
        string state,
        List<string> names,
        DateTimeOffset? changedOn,
        string summary
    )
    {
        ChangeKey = changeKey;
        State = state;
        Names = names;
        ChangedOn = changedOn;
        Summary = summary;
    }
}
