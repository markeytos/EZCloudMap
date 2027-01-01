using System.Text.Json;

namespace EZCloudMap.Core.Services;

public static class JsonElementExtensions
{
    /// Follows a dotted path without caring about case, because Azure's own casing varies.
    public static JsonElement? Find(this JsonElement element, string path)
    {
        // Names such as "@odata.nextLink" contain a dot, so try the whole path first.
        JsonElement? wholeMatch = FindChild(element, path);
        if (wholeMatch != null)
        {
            return wholeMatch;
        }
        JsonElement current = element;
        foreach (string propertyName in path.Split('.'))
        {
            JsonElement? child = FindChild(current, propertyName);
            if (child == null)
            {
                return null;
            }
            current = child.Value;
        }
        return current;
    }

    public static string? GetText(this JsonElement element, string path)
    {
        JsonElement? found = element.Find(path);
        switch (found?.ValueKind)
        {
            case JsonValueKind.String:
                return found.Value.GetString();
            case JsonValueKind.True:
                return "true";
            case JsonValueKind.False:
                return "false";
            case JsonValueKind.Number:
                return found.Value.GetRawText();
            default:
                return null;
        }
    }

    public static List<JsonElement> GetItems(this JsonElement element, string path)
    {
        JsonElement? found = element.Find(path);
        return found?.ValueKind == JsonValueKind.Array ? found.Value.EnumerateArray().ToList() : [];
    }

    public static List<string> GetTexts(this JsonElement element, string path)
    {
        return element
            .GetItems(path)
            .Where(item => item.ValueKind == JsonValueKind.String)
            .Select(item => item.GetString()!)
            .ToList();
    }

    private static JsonElement? FindChild(JsonElement element, string propertyName)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            return null;
        }
        if (element.TryGetProperty(propertyName, out JsonElement exactMatch))
        {
            return exactMatch;
        }
        foreach (JsonProperty property in element.EnumerateObject())
        {
            if (string.Equals(property.Name, propertyName, StringComparison.OrdinalIgnoreCase))
            {
                return property.Value;
            }
        }
        return null;
    }
}
