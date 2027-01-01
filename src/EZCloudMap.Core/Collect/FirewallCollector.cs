using System.Globalization;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Reads the firewalls that Azure keeps apart from the resource they protect. The default action is
/// only set once the rules were read, so that nobody takes "not known" for "no limit".
public class FirewallCollector
{
    private const string AnySource = "Any";

    // Looks like a service tag, but means every subnet with a service endpoint.
    private const string AnySubnet = "AnyVnets";

    private readonly IAzureReader _reader;

    public FirewallCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(CloudNode resource, CancellationToken cancellationToken)
    {
        List<string> allowedRanges;
        string defaultAction = "Deny";
        switch (resource.GetSetting(SettingNames.ResourceType))
        {
            case ResourceTypes.SqlServer:
                allowedRanges = await ReadRangesAsync(resource, "2021-11-01", cancellationToken);
                break;
            case ResourceTypes.PostgreSql:
                allowedRanges = await ReadRangesAsync(resource, "2022-12-01", cancellationToken);
                break;
            case ResourceTypes.MySql:
                allowedRanges = await ReadRangesAsync(resource, "2021-05-01", cancellationToken);
                break;
            case ResourceTypes.Redis:
                allowedRanges = await ReadRangesAsync(resource, "2023-08-01", cancellationToken);
                // Unlike the databases, Redis lets everyone in until the first rule exists.
                defaultAction = allowedRanges.Count == 0 ? "Allow" : "Deny";
                break;
            default:
                // Service Bus and Event Hubs have one rule set, with a default action of its own.
                List<JsonElement> ruleSets = await _reader.ListResourceManagerAsync(
                    $"{resource.ID}/networkRuleSets?api-version=2021-11-01",
                    cancellationToken
                );
                allowedRanges = ruleSets
                    .SelectMany(ruleSet => ruleSet.GetItems("properties.ipRules"))
                    .Select(rule => rule.GetText("ipMask") ?? "")
                    .Where(addressRange => addressRange != "")
                    .ToList();
                defaultAction =
                    ruleSets.FirstOrDefault().GetText("properties.defaultAction") ?? "Allow";
                break;
        }
        resource.With(SettingNames.DefaultAction, defaultAction);
        resource.WithList(SettingNames.AllowedIPRanges, allowedRanges);
    }

    /// Azure stores the access restrictions of a web app with its configuration.
    public static void ReadWebAppRules(
        CloudNode webApp,
        JsonElement configuration,
        bool hasPrivateEndpoint
    )
    {
        // Until someone chooses, a private endpoint closes the public way in. The web app itself
        // can't tell: Resource Graph shows “Enabled” there, also when nobody chose anything.
        string? chosenAccess = configuration.GetText("publicNetworkAccess");
        bool isClosedByEndpoint = hasPrivateEndpoint && string.IsNullOrEmpty(chosenAccess);
        if (isClosedByEndpoint || string.Equals(chosenAccess, "Disabled", StringComparison.OrdinalIgnoreCase))
        {
            webApp.With(SettingNames.DefaultAction, "Deny");
            return;
        }
        List<JsonElement> rules = configuration
            .GetItems("rules")
            .OrderBy(rule => long.Parse(rule.GetText("priority") ?? "0", CultureInfo.InvariantCulture))
            .ToList();
        List<AddressRange> notDenied = AddressRange.Parse(AnySource);
        List<string> allowedSources = [];
        foreach (JsonElement rule in rules)
        {
            // Rules for a subnet have no address. They let nobody in from the internet.
            List<string> sources = (rule.GetText("ipAddress") ?? "")
                .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToList();
            bool isAllow = string.Equals(
                rule.GetText("action"),
                "Allow",
                StringComparison.OrdinalIgnoreCase
            );
            bool hasHeaderFilter =
                rule.Find("headers") is { ValueKind: JsonValueKind.Object } headers
                && headers.EnumerateObject().Any();
            if (isAllow)
            {
                allowedSources.AddRange(sources.Where(source => IsReachable(source, notDenied)));
            }
            // The sender picks the headers, so a deny that needs one keeps nobody out.
            else if (!hasHeaderFilter)
            {
                notDenied = AddressRange.Subtract(
                    notDenied,
                    sources.SelectMany(AddressRange.Parse).ToList()
                );
            }
        }
        string defaultAction =
            configuration.GetText("defaultAction") is { Length: > 0 } chosenAction ? chosenAction
            : rules.Count == 0 ? "Allow"
            : "Deny";
        bool isOpen =
            defaultAction == "Allow" && notDenied.Count > 0
            || allowedSources.Contains(AnySource, StringComparer.OrdinalIgnoreCase);
        webApp.With(SettingNames.DefaultAction, isOpen ? "Allow" : "Deny");
        webApp.WithList(SettingNames.AllowedIPRanges, isOpen ? [] : allowedSources.Distinct().ToList());
    }

    private static bool IsReachable(string source, List<AddressRange> notDenied)
    {
        if (source.Equals(AnySubnet, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        List<AddressRange> ranges = AddressRange.Parse(source);
        bool isServiceTag = ranges.Count == 0;
        return isServiceTag || AddressRange.Intersect(ranges, notDenied).Count > 0;
    }

    private async Task<List<string>> ReadRangesAsync(
        CloudNode resource,
        string apiVersion,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> firewallRules = await _reader.ListResourceManagerAsync(
            $"{resource.ID}/firewallRules?api-version={apiVersion}",
            cancellationToken
        );
        // Redis has shorter names for the same two fields.
        return firewallRules
            .Select(rule =>
            {
                string? start = rule.GetText("properties.startIpAddress") ?? rule.GetText("properties.startIP");
                string? end = rule.GetText("properties.endIpAddress") ?? rule.GetText("properties.endIP");
                return $"{start}-{end}";
            })
            .ToList();
    }
}
