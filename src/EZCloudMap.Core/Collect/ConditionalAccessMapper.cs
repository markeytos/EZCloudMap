using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Turns a Conditional Access policy into a flat list such as "users.excludeUsers={object ID}",
/// so that any change to who, what or how is seen, including settings Microsoft adds later.
public static class ConditionalAccessMapper
{
    // Microsoft edits these without changing what the policy does.
    private static readonly List<string> DescriptiveNames =
    [
        "displayName", "description", "createdDateTime", "modifiedDateTime",
    ];

    public static CloudNode Map(JsonElement policy)
    {
        List<string> rules = [];
        AddRules(rules, "", policy.Find("conditions"));
        AddRules(rules, "grantControls", policy.Find("grantControls"));
        AddRules(rules, "sessionControls", policy.Find("sessionControls"));
        return new CloudNode(
            "conditional-access:" + policy.GetText("id"),
            NodeTypes.ConditionalAccess,
            policy.GetText("displayName") ?? "Policy"
        )
            .With(SettingNames.State, policy.GetText("state"))
            .WithList(SettingNames.PolicyRules, rules.Distinct().ToList());
    }

    private static void AddRules(List<string> rules, string path, JsonElement? element)
    {
        switch (element?.ValueKind)
        {
            case null:
            case JsonValueKind.Null:
            case JsonValueKind.Undefined:
                break;
            case JsonValueKind.Object:
                foreach (JsonProperty property in element.Value.EnumerateObject())
                {
                    if (!property.Name.Contains('@') && !DescriptiveNames.Contains(property.Name))
                    {
                        string propertyPath = path == "" ? property.Name : $"{path}.{property.Name}";
                        AddRules(rules, propertyPath, property.Value);
                    }
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.Value.EnumerateArray())
                {
                    AddRules(rules, path, item);
                }
                break;
            default:
                rules.Add($"{path}={element.Value}");
                break;
        }
    }
}
