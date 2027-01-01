using System.Text.Json.Serialization;

namespace EZCloudMap.Core.Models;

public class CloudEdge
{
    public const string ActiveState = "active";
    public const string EligibleState = "eligible";

    public string From { get; }
    public string To { get; }
    public string Kind { get; }
    public string Label { get; }
    public string State { get; }
    public SortedDictionary<string, string> Settings { get; }

    [JsonConstructor]
    public CloudEdge(
        string from,
        string to,
        string kind,
        string label,
        string state,
        SortedDictionary<string, string>? settings
    )
    {
        From = from;
        To = to;
        Kind = kind;
        Label = label;
        State = state;
        Settings = settings ?? [];
    }

    public CloudEdge(string from, string to, string kind, string label)
        : this(from, to, kind, label, ActiveState, null) { }

    // The label stays out, because it changes when a role is renamed or its name can't be read.
    [JsonIgnore]
    public string Key
    {
        get
        {
            string? roleID = Settings.GetValueOrDefault(SettingNames.RoleDefinitionID);
            return string.Join('|', From, Kind, To, roleID, State);
        }
    }

    public CloudEdge With(string settingName, string? settingValue)
    {
        if (!string.IsNullOrEmpty(settingValue))
        {
            Settings[settingName] = settingValue;
        }
        return this;
    }
}
