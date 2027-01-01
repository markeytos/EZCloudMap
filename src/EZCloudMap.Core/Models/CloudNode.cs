using System.Text.Json.Serialization;

namespace EZCloudMap.Core.Models;

public class CloudNode
{
    public string ID { get; }
    public string Type { get; }
    public string Name { get; }

    // The scope or object that contains this one. Role assignments are inherited along this chain.
    public string? ParentID { get; }
    public SortedDictionary<string, string> Settings { get; }
    public SortedDictionary<string, List<string>> Lists { get; }

    [JsonConstructor]
    public CloudNode(
        string id,
        string type,
        string name,
        string? parentID,
        SortedDictionary<string, string>? settings,
        SortedDictionary<string, List<string>>? lists
    )
    {
        ID = id;
        Type = type;
        Name = name;
        ParentID = parentID;
        Settings = settings ?? [];
        Lists = lists ?? [];
    }

    public CloudNode(string id, string type, string name, string? parentID = null)
        : this(id, type, name, parentID, null, null) { }

    public string? GetSetting(string settingName)
    {
        return Settings.GetValueOrDefault(settingName);
    }

    public bool IsSettingTrue(string settingName)
    {
        return string.Equals(GetSetting(settingName), "true", StringComparison.OrdinalIgnoreCase);
    }

    public bool IsSettingFalse(string settingName)
    {
        return string.Equals(GetSetting(settingName), "false", StringComparison.OrdinalIgnoreCase);
    }

    public DateTimeOffset? GetDate(string settingName)
    {
        bool isDate = DateTimeOffset.TryParse(
            GetSetting(settingName),
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal,
            out DateTimeOffset date
        );
        return isDate ? date : null;
    }

    public List<string> GetList(string listName)
    {
        return Lists.GetValueOrDefault(listName) ?? [];
    }

    public CloudNode With(string settingName, string? settingValue)
    {
        if (!string.IsNullOrEmpty(settingValue))
        {
            Settings[settingName] = settingValue;
        }
        return this;
    }

    public CloudNode WithList(string listName, List<string> listValues)
    {
        if (listValues.Count > 0)
        {
            Lists[listName] = listValues.Order(StringComparer.OrdinalIgnoreCase).ToList();
        }
        return this;
    }

    public bool IsResourceType(string resourceType)
    {
        return Type == NodeTypes.Resource
            && string.Equals(
                GetSetting(SettingNames.ResourceType),
                resourceType,
                StringComparison.OrdinalIgnoreCase
            );
    }
}
