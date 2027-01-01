namespace EZCloudMap.Core.Analysis;

public enum BoxTone
{
    Normal,
    Grant,
    Risky,
}

public class MapBox
{
    public string Key { get; }
    public string Title { get; }
    public string Subtitle { get; }
    public BoxTone Tone { get; }
    public string Explanation { get; }
    public int Column { get; set; }
    public int Row { get; set; }

    public MapBox(string key, string title, string subtitle, BoxTone tone, string explanation)
    {
        Key = key;
        Title = title;
        Subtitle = subtitle;
        Tone = tone;
        Explanation = explanation;
    }
}

public class MapLink
{
    public string FromKey { get; }
    public string ToKey { get; }
    public string Label { get; }
    public AccessLevel Level { get; }

    public MapLink(string fromKey, string toKey, string label, AccessLevel level)
    {
        FromKey = fromKey;
        ToKey = toKey;
        Label = label;
        Level = level;
    }
}

public class AccessMap
{
    public string Summary { get; }
    public List<MapBox> Boxes { get; }
    public List<MapLink> Links { get; }

    // How many boxes were left out to keep the picture readable.
    public int HiddenCount { get; }

    public AccessMap(string summary, List<MapBox> boxes, List<MapLink> links, int hiddenCount)
    {
        Summary = summary;
        Boxes = boxes;
        Links = links;
        HiddenCount = hiddenCount;
    }
}
