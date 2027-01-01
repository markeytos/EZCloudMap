using System.Text.Json;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Models;

/// One inbound rule of a network security group, stored in a snapshot as a single line of text.
public class InboundRule
{
    private const char Separator = '|';
    private const string AnyDestination = "*";

    public int Priority { get; }
    public bool IsAllow { get; }
    public string Protocol { get; }
    public List<string> Sources { get; }
    public List<string> Ports { get; }

    // Address prefixes, service tags and application security group IDs. Empty when not recorded.
    public List<string> Destinations { get; }
    public List<AddressRange> SourceRanges { get; }
    public string Name { get; }

    public InboundRule(
        int priority,
        bool isAllow,
        string protocol,
        List<string> sources,
        List<string> ports,
        string name,
        List<string>? destinations = null
    )
    {
        Priority = priority;
        IsAllow = isAllow;
        Protocol = protocol;
        Sources = sources;
        Ports = ports;
        Name = name;
        Destinations = destinations ?? [AnyDestination];
        SourceRanges = sources.SelectMany(AddressRange.Parse).ToList();
    }

    public bool IsFromAnywhere
    {
        get
        {
            return AddressRange.CoversInternet(SourceRanges);
        }
    }

    public bool CoversTcpPort(int port)
    {
        bool coversProtocol = Protocol is "*" or "tcp";
        return coversProtocol && Ports.Any(range => IsPortInRange(port, range));
    }

    public string ToText()
    {
        return string.Join(
            Separator,
            Priority.ToString("D5"),
            IsAllow ? "allow" : "deny",
            Protocol,
            string.Join(',', Sources),
            string.Join(',', Ports),
            Name.Replace(Separator, ' '),
            string.Join(',', Destinations)
        );
    }

    public static InboundRule? FromText(string ruleText)
    {
        string[] parts = ruleText.Split(Separator);
        // Snapshots made before destinations were recorded have six parts.
        if (parts.Length is not (6 or 7) || !int.TryParse(parts[0], out int priority))
        {
            return null;
        }
        return new InboundRule(
            priority,
            parts[1] == "allow",
            parts[2],
            SplitTexts(parts[3]),
            SplitTexts(parts[4]),
            parts[5],
            parts.Length == 7 ? SplitTexts(parts[6]) : []
        );
    }

    public static InboundRule FromJson(JsonElement rule)
    {
        return new InboundRule(
            int.Parse(rule.GetText("properties.priority") ?? "65000"),
            string.Equals(
                rule.GetText("properties.access"),
                "Allow",
                StringComparison.OrdinalIgnoreCase
            ),
            (rule.GetText("properties.protocol") ?? "*").ToLowerInvariant(),
            GetOneOrMany(rule, "properties.sourceAddressPrefix", "properties.sourceAddressPrefixes"),
            GetOneOrMany(rule, "properties.destinationPortRange", "properties.destinationPortRanges"),
            rule.GetText("name") ?? "",
            GetDestinations(rule)
        );
    }

    /// The sender picks the source port, so a deny for only some of them keeps nobody out.
    public static bool IsDenyThatCanBeAvoided(JsonElement rule)
    {
        List<string> sourcePorts = GetOneOrMany(
            rule,
            "properties.sourcePortRange",
            "properties.sourcePortRanges"
        );
        bool isDeny = string.Equals(
            rule.GetText("properties.access"),
            "Deny",
            StringComparison.OrdinalIgnoreCase
        );
        return isDeny && sourcePorts.Count > 0 && !CoversEveryPort(sourcePorts);
    }

    private static bool CoversEveryPort(List<string> ranges)
    {
        return ranges.Contains("*")
            || Enumerable.Range(1, ushort.MaxValue).All(port =>
                ranges.Any(range => IsPortInRange(port, range))
            );
    }

    private static List<string> GetDestinations(JsonElement rule)
    {
        List<string> destinations = GetOneOrMany(
            rule,
            "properties.destinationAddressPrefix",
            "properties.destinationAddressPrefixes"
        );
        List<string> securityGroupIDs = rule.GetItems("properties.destinationApplicationSecurityGroups")
            .Select(securityGroup => securityGroup.GetText("id"))
            .Where(securityGroupID => !string.IsNullOrEmpty(securityGroupID))
            .Select(securityGroupID => CloudIDs.ForAzure(securityGroupID!))
            .ToList();
        return destinations.Concat(securityGroupIDs).ToList();
    }

    private static List<string> SplitTexts(string joinedTexts)
    {
        return joinedTexts.Split(',', StringSplitOptions.RemoveEmptyEntries).ToList();
    }

    private static List<string> GetOneOrMany(JsonElement rule, string onePath, string manyPath)
    {
        List<string> texts = rule.GetTexts(manyPath);
        string? single = rule.GetText(onePath);
        if (!string.IsNullOrEmpty(single))
        {
            texts.Add(single);
        }
        return texts;
    }

    public static bool IsPortInRange(int port, string range)
    {
        if (range == "*")
        {
            return true;
        }
        string[] bounds = range.Split('-');
        return int.TryParse(bounds[0], out int lowest)
            && int.TryParse(bounds[^1], out int highest)
            && port >= lowest
            && port <= highest;
    }
}
