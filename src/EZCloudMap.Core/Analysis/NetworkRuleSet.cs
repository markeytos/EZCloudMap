using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// The inbound rules of one network security group, evaluated the way Azure does: lowest priority
/// number first, and the first rule that matches decides.
public class NetworkRuleSet
{
    private const string AnyDestination = "*";

    // Traffic has already been sent on to the private address when Azure checks the rules, so these
    // include every machine, and “Internet” as a destination includes none.
    private static readonly List<string> WholeDestinations = ["*", "any", "0.0.0.0/0", "virtualnetwork"];

    private readonly List<InboundRule> _rules = [];
    private readonly bool _isReadable = true;

    public static readonly NetworkRuleSet Unreadable = new();

    private NetworkRuleSet()
    {
        _isReadable = false;
    }

    public NetworkRuleSet(CloudNode ruleSet)
    {
        foreach (string ruleText in ruleSet.GetList(SettingNames.InboundRules))
        {
            InboundRule? rule = InboundRule.FromText(ruleText);
            if (rule == null)
            {
                _isReadable = false;
                continue;
            }
            _rules.Add(rule);
        }
        _rules = _rules.OrderBy(rule => rule.Priority).ToList();
    }

    public bool IsOpenToAnyone(int port)
    {
        List<string> destinations = _rules
            .Where(rule => rule.IsAllow && rule.CoversTcpPort(port))
            .SelectMany(rule => rule.Destinations)
            .Select(destination => IsWhole(destination) ? AnyDestination : destination)
            .Distinct()
            .ToList();
        return destinations.Any(destination =>
            AddressRange.CoversInternet(
                new List<bool> { false, true }
                    .SelectMany(isIPv6 =>
                        FindAllowed(port, isIPv6, new NetworkTarget(destination, [destination]), false)
                    )
                    .ToList()
            )
        );
    }

    /// The internet addresses that may connect. Where something could not be read, the caller
    /// chooses whether that counts as open, so asking twice shows if the answer is certain.
    public List<AddressRange> FindAllowed(
        int port,
        bool isIPv6,
        NetworkTarget target,
        bool countsUnreadAsOpen
    )
    {
        List<AddressRange> undecided = [AddressRange.GetInternet(isIPv6)];
        if (!_isReadable)
        {
            return countsUnreadAsOpen ? undecided : [];
        }
        List<AddressRange> allowed = [];
        foreach (InboundRule rule in _rules)
        {
            if (rule.SourceRanges.Count == 0 || !rule.CoversTcpPort(port))
            {
                continue;
            }
            bool isForTarget = IsFor(rule, target) ?? rule.IsAllow == countsUnreadAsOpen;
            if (!isForTarget)
            {
                continue;
            }
            List<AddressRange> stillUndecided = AddressRange.Subtract(undecided, rule.SourceRanges);
            if (rule.IsAllow)
            {
                allowed.AddRange(AddressRange.Subtract(undecided, stillUndecided));
            }
            undecided = stillUndecided;
            if (undecided.Count == 0)
            {
                break;
            }
        }
        return allowed;
    }

    /// Null when it can't be told.
    private static bool? IsFor(InboundRule rule, NetworkTarget target)
    {
        bool isUncertain = rule.Destinations.Count == 0;
        foreach (string destination in rule.Destinations)
        {
            if (IsWhole(destination) || target.Names.Contains(destination))
            {
                return true;
            }
            bool isSecurityGroup = destination.StartsWith('/');
            if (isSecurityGroup || destination.Equals("internet", StringComparison.OrdinalIgnoreCase))
            {
                isUncertain |= isSecurityGroup && !target.IsKnown;
                continue;
            }
            List<AddressRange> destinationRanges = AddressRange.Parse(destination);
            if (destinationRanges.Count == 0 || target.Ranges.Count == 0)
            {
                isUncertain |= !target.Names.Contains(AnyDestination);
                continue;
            }
            if (AddressRange.Subtract(target.Ranges, destinationRanges).Count == 0)
            {
                return true;
            }
        }
        return isUncertain ? null : false;
    }

    private static bool IsWhole(string destination)
    {
        return WholeDestinations.Contains(destination, StringComparer.OrdinalIgnoreCase);
    }
}

/// What a rule's destination is compared with: one private address and the groups it is in.
public class NetworkTarget
{
    public static readonly NetworkTarget Unknown = new(null, []);

    public List<AddressRange> Ranges { get; }
    public List<string> Names { get; }
    public bool IsKnown { get; }

    public NetworkTarget(string? address, List<string> securityGroupIDs)
    {
        Ranges = address == null ? [] : AddressRange.Parse(address);
        Names = address == null ? securityGroupIDs : [address, .. securityGroupIDs];
        IsKnown = address != null;
    }

    public bool CanHaveFamily(bool isIPv6)
    {
        return Ranges.Count == 0 || Ranges.Any(range => range.IsIPv6 == isIPv6);
    }
}
