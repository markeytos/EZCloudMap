using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Services;

/// Replaces names, IDs, addresses and certificates so a snapshot can be shown to someone else.
/// The same value always becomes the same replacement inside one file, so the map still connects.
public partial class SnapshotRedactor
{
    private static readonly List<string> SafeSettings =
    [
        SettingNames.ResourceType, SettingNames.Location, SettingNames.Kind,
        SettingNames.PublicNetworkAccess, SettingNames.DefaultAction, SettingNames.LocalAuthDisabled,
        SettingNames.MinimumTls, SettingNames.RbacAuthorization, SettingNames.PurgeProtection,
        SettingNames.AnonymousAccess, SettingNames.SharedKeyAccess, SettingNames.EntraOnlySignIn, SettingNames.EntraSignIn,
        SettingNames.TemplateDeployment,
        SettingNames.PrivateCluster, SettingNames.AdminUser, SettingNames.CustomRole,
        SettingNames.CreatedOn, SettingNames.UserType, SettingNames.Enabled, SettingNames.ForeignApp,
        SettingNames.CredentialType, SettingNames.StartsOn, SettingNames.ExpiresOn,
        SettingNames.Permissions, SettingNames.EnforcementMode, SettingNames.Category,
        SettingNames.Level, SettingNames.Tier, SettingNames.Severity, SettingNames.Frequency,
        SettingNames.Threshold, SettingNames.ClosesIncidents, SettingNames.LastRow,
        SettingNames.SentinelEnabled, SettingNames.State, SettingNames.RoleAssignable,
        SettingNames.HiddenMembers,
        NetworkExposureFinder.PortsSetting,
    ];
    private static readonly List<string> SafeLists =
    [
        SettingNames.Actions, SettingNames.NotActions, SettingNames.DataActions,
        SettingNames.NotDataActions, SettingNames.Categories,
    ];
    private static readonly List<string> NodeTypesWithPublicNames =
    [
        NodeTypes.RootScope, NodeTypes.GraphPermission, NodeTypes.DefenderPlan,
    ];
    // Values that mean the same in every tenant. Everything else in a policy can name something.
    private static readonly List<string> PublicPolicyValues =
    [
        "All", "None", "AllTrusted", "GuestsOrExternalUsers", "Office365", "MicrosoftAdminPortals",
    ];
    private static readonly List<string> PublicPolicyRules =
    [
        "clientAppTypes", "signInRiskLevels", "userRiskLevels", "servicePrincipalRiskLevels",
        "platforms.includePlatforms", "platforms.excludePlatforms", "grantControls.operator",
        "grantControls.builtInControls",
    ];

    // One /8 block. No company's own addresses are that wide.
    private const double ShareOfWideRange = 1.0 / 256;

    // Here 0.0.0.0 stands for every machine in Azure, and is the same in every tenant.
    private static readonly List<string> AllAzureAddresses =
    [
        NetworkExposureFinder.AllAzureServices, "0.0.0.0", "0.0.0.0/32",
    ];
    private static readonly AddressRange EveryIPv6 = new(0, UInt128.MaxValue, true);

    // Half of the internet and all of it, for IPv4 and for IPv6.
    private static readonly Dictionary<bool, List<string>> WideRangesByFamily = new()
    {
        [false] = ["0.0.0.0/1", "0.0.0.0/0"],
        [true] = ["2000::/4", "::/0"],
    };

    private readonly byte[] _hashKey = RandomNumberGenerator.GetBytes(32);
    private HashSet<string> _customRoleIDs = [];
    private List<string> _tableNames = [];
    private List<ReplacedAddress> _replacedIPv4 = [];
    private List<ReplacedAddress> _replacedIPv6 = [];

    public Snapshot Redact(Snapshot snapshot)
    {
        _customRoleIDs = snapshot
            .Nodes.Where(node => node.IsSettingTrue(SettingNames.CustomRole))
            .Select(node => node.ID)
            .ToHashSet();
        _tableNames = snapshot
            .Nodes.Where(node => node.Type == NodeTypes.LogTable)
            .Select(node => node.Name)
            // The report also misses these when they have no rows, and so no table of their own here.
            .Union(BlindSpotAnalyzer.SteadyTables)
            .ToList();
        List<ReplacedAddress> replacedAddresses = ReplacePrivateRanges(snapshot);
        _replacedIPv4 = replacedAddresses.Where(address => !address.IsIPv6).ToList();
        _replacedIPv6 = replacedAddresses.Where(address => address.IsIPv6).ToList();
        return new Snapshot(
            snapshot.Schema,
            snapshot.ScannedAt,
            Hide("tenant", snapshot.TenantID),
            "Redacted tenant",
            true,
            // Failure details can hold resource names.
            snapshot
                .Coverage.Select(coverage => new ScanCoverage(
                    coverage.Area,
                    coverage.State,
                    "",
                    coverage.UnreadItems.Select(RedactID).ToList()
                ))
                .ToList(),
            snapshot.Nodes.Select(RedactNode).ToList(),
            snapshot.Edges.Select(RedactEdge).ToList()
        );
    }

    private CloudNode RedactNode(CloudNode node)
    {
        bool isBuiltInRole =
            node.Type is (NodeTypes.RoleDefinition or NodeTypes.DirectoryRole)
            && !node.IsSettingTrue(SettingNames.CustomRole);
        bool isMicrosoftTable = node.Type == NodeTypes.LogTable && IsMicrosoftTable(node.Name);
        bool keepsName =
            isBuiltInRole || isMicrosoftTable || NodeTypesWithPublicNames.Contains(node.Type);
        CloudNode redacted = new(
            RedactID(node.ID),
            node.Type,
            keepsName ? node.Name : Hide(node.Type, node.Name),
            node.ParentID == null ? null : RedactID(node.ParentID)
        );
        foreach (KeyValuePair<string, string> setting in node.Settings)
        {
            if (setting.Key == SettingNames.Certificate)
            {
                CertificateDetails certificate = new CertificateInspector([]).Inspect(setting.Value);
                redacted.With(SettingNames.RedactedOrigin, certificate.Origin.ToString());
                redacted.With(
                    SettingNames.RedactedKey,
                    Hide("key", CertificateInspector.GetKeyFingerprint(node) ?? "")
                );
                continue;
            }
            redacted.With(setting.Key, RedactSetting(setting.Key, setting.Value));
        }
        foreach (KeyValuePair<string, List<string>> list in node.Lists)
        {
            redacted.WithList(list.Key, RedactList(list.Key, list.Value));
        }
        return redacted;
    }

    private static bool IsMicrosoftTable(string tableName)
    {
        // Tables that a customer makes always get a suffix such as _CL. Microsoft's have no underscore.
        return !tableName.Contains('_');
    }

    private CloudEdge RedactEdge(CloudEdge edge)
    {
        string roleID = edge.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID) ?? edge.To;
        string roleType =
            edge.Kind == EdgeKinds.DirectoryRole ? NodeTypes.DirectoryRole : NodeTypes.RoleDefinition;
        CloudEdge redacted = new(
            RedactID(edge.From),
            RedactID(edge.To),
            edge.Kind,
            _customRoleIDs.Contains(roleID) ? Hide(roleType, edge.Label) : edge.Label,
            edge.State,
            null
        );
        foreach (KeyValuePair<string, string> setting in edge.Settings)
        {
            redacted.With(setting.Key, RedactSetting(setting.Key, setting.Value));
        }
        return redacted;
    }

    private string RedactSetting(string settingName, string settingValue)
    {
        if (SafeSettings.Contains(settingName))
        {
            return settingValue;
        }
        switch (settingName)
        {
            case SettingNames.Query:
                return RedactQuery(settingValue);
            case SettingNames.PublicIPAddress:
                return RedactPublicIP(settingValue);
            case SettingNames.Condition:
                return RedactCondition(settingValue);
            case SettingNames.RoleDefinitionID:
            case SettingNames.SubnetID:
            case SettingNames.ScopedApp:
            case SettingNames.ScopedGroup:
            case SettingNames.NetworkSecurityGroup:
            case SettingNames.WorkspaceID when settingValue.StartsWith('/'):
                return RedactID(settingValue);
            default:
                return Hide(settingName, settingValue);
        }
    }

    /// Also keeps which tables a rule reads, because the report says when one of them goes silent.
    private string RedactQuery(string query)
    {
        List<string> tableNames = LoggedEvent
            .FindTables(query, _tableNames)
            .Select(tableName =>
                IsMicrosoftTable(tableName) ? tableName : Hide(NodeTypes.LogTable, tableName)
            )
            .ToList();
        return string.Join("; ", tableNames.Prepend(BlindSpotAnalyzer.KeepWatchedWords(query)));
    }

    private List<string> RedactList(string listName, List<string> listValues)
    {
        if (SafeLists.Contains(listName))
        {
            return listValues;
        }
        switch (listName)
        {
            case SettingNames.AllowedIPRanges:
                return RedactSources(listValues);
            case NetworkExposureFinder.PrivateIPsList:
                return listValues.Select(RedactPrivateIP).ToList();
            case SettingNames.SubnetsWithoutRules:
                // These are the last part of a subnet's ID, and are looked up by it.
                return listValues.Select(subnetName => Hide("id", subnetName)).ToList();
            case SettingNames.InboundRules:
                return listValues.Select(RedactRule).ToList();
            case SettingNames.PolicyRules:
                return listValues.Select(RedactPolicyRule).ToList();
            case ResourceMapper.NetworkInterfacesList:
            case ResourceMapper.PublicIPsList:
            case ResourceMapper.AppliesToList:
            case NetworkExposureFinder.SecurityGroupsList:
            case NetworkExposureFinder.LoadBalancersList:
                return listValues.Select(RedactID).ToList();
            default:
                return listValues.Select(listValue => Hide(listName, listValue)).ToList();
        }
    }

    private string RedactRule(string ruleText)
    {
        InboundRule? rule = InboundRule.FromText(ruleText);
        return rule == null
            ? Hide("rule", ruleText)
            : new InboundRule(
                rule.Priority,
                rule.IsAllow,
                rule.Protocol,
                RedactSources(rule.Sources),
                rule.Ports,
                Hide("rule", rule.Name),
                rule.Destinations.Select(RedactDestination).Distinct().ToList()
            ).ToText();
    }

    private string RedactPolicyRule(string policyRule)
    {
        string[] nameAndValue = policyRule.Split('=', 2);
        bool isPublic =
            nameAndValue.Length == 2
            && (
                PublicPolicyRules.Contains(nameAndValue[0])
                || PublicPolicyValues.Contains(nameAndValue[1])
            );
        return isPublic ? policyRule : $"{nameAndValue[0]}={Hide("value", policyRule)}";
    }

    /// Keeps what a condition limits, which is made of Microsoft's own names, and hides who and what
    /// it names: object IDs, and quoted texts such as container names.
    private string RedactCondition(string condition)
    {
        // Otherwise it can't be told what is inside a text and what is not.
        bool hasClearTexts = condition.Count(letter => letter == '\'') % 2 == 0 && !condition.Contains("\\'");
        if (!hasClearTexts)
        {
            return Hide("condition", condition);
        }
        string withoutTexts = QuotedText()
            .Replace(
                condition,
                quoted =>
                    quoted.Value.StartsWith("'Microsoft.", StringComparison.OrdinalIgnoreCase)
                        ? quoted.Value
                        : $"'{Hide("text", quoted.Value)}'"
            );
        string withoutNames = TagOrAttributeName()
            .Replace(withoutTexts, chosenName => Hide("name", chosenName.Value));
        return ObjectID().Replace(withoutNames, objectID => Hide("id", objectID.Value));
    }

    private string RedactAddress(string address)
    {
        bool isAddress = IPAddress.TryParse(address.Split('/', '-')[0], out _);
        if (!isAddress || AllAzureAddresses.Contains(address))
        {
            return address;
        }
        return DescribeWideRange(AddressRange.Parse(address)) ?? Hide("address", address);
    }

    /// Wide ranges carry meaning, so they stay readable, but without the exact addresses where they
    /// start and end. Null when the range is too narrow to show.
    private static string? DescribeWideRange(List<AddressRange> ranges)
    {
        if (ranges.Count != 1)
        {
            return null;
        }
        AddressRange range = ranges[0];
        AddressRange internet = range.IsIPv6 ? EveryIPv6 : AddressRange.GetInternet(false);
        if (range.First == internet.First && range.Last == internet.Last)
        {
            return range.IsIPv6 ? "::/0" : "0.0.0.0/0";
        }
        int shownBits = range.IsIPv6 ? 16 : 8;
        int hiddenBits = (range.IsIPv6 ? 128 : 32) - shownBits;
        UInt128 blockSize = UInt128.One << hiddenBits;
        // Only blocks that are in the range as a whole, so that it never looks wider than it is.
        UInt128 firstBlock = (range.First >> hiddenBits) + (range.First % blockSize == 0 ? 0u : 1u);
        UInt128 lastBlock = range.Last >> hiddenBits;
        bool isLastBlockWhole = range.Last % blockSize == blockSize - 1;
        if (!isLastBlockWhole && lastBlock == 0)
        {
            return null;
        }
        lastBlock -= isLastBlockWhole ? 0u : 1u;
        if (firstBlock > lastBlock || AddressRange.GetInternetShare(ranges, range.IsIPv6) < ShareOfWideRange)
        {
            return null;
        }
        return range.IsIPv6
            ? $"{(uint)firstBlock:x}::-{(uint)lastBlock:x}:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            : $"{firstBlock}.0.0.0-{lastBlock}.255.255.255";
    }

    /// Ranges can add up to an open door, which must not look closed once some of them are hidden.
    private List<string> RedactSources(List<string> sources)
    {
        List<string> redacted = sources.Select(RedactAddress).ToList();
        List<AddressRange> realRanges = sources.SelectMany(AddressRange.Parse).ToList();
        foreach (KeyValuePair<bool, List<string>> family in WideRangesByFamily)
        {
            double realShare = AddressRange.GetInternetShare(realRanges, family.Key);
            // From half of the internet to all of it: the same steps as in the report.
            string? openRange = realShare switch
            {
                >= 0.99 => family.Value[1],
                >= 0.5 => family.Value[0],
                _ => null,
            };
            if (openRange == null)
            {
                continue;
            }
            double openShare = AddressRange.GetInternetShare(AddressRange.Parse(openRange), family.Key);
            List<AddressRange> shownRanges = redacted.SelectMany(AddressRange.Parse).ToList();
            if (AddressRange.GetInternetShare(shownRanges, family.Key) < Math.Min(openShare, 0.99))
            {
                redacted.Add(openRange);
            }
        }
        return redacted;
    }

    /// Rules are matched with machines by address, so machines get other addresses, not hidden ones.
    /// They keep their order, so that a range of real addresses is still one range afterwards.
    /// Every place where a range starts or ends gets one, so ranges also keep which of them covers which.
    private static List<ReplacedAddress> ReplacePrivateRanges(Snapshot snapshot)
    {
        List<ReplacedAddress> replacedAddresses = [];
        List<string> destinations = snapshot
            .Nodes.SelectMany(node => node.GetList(SettingNames.InboundRules))
            .Distinct()
            .SelectMany(ruleText => InboundRule.FromText(ruleText)?.Destinations ?? [])
            .Where(destination => AddressRange.Parse(destination).Count == 1)
            .ToList();
        List<AddressRange> ranges = snapshot
            .Nodes.SelectMany(node => node.GetList(NetworkExposureFinder.PrivateIPsList))
            .Concat(destinations)
            .Distinct()
            .SelectMany(AddressRange.Parse)
            .ToList();
        List<AddressRange> addresses = ranges
            .Concat(
                ranges
                    .Where(range => range.Last < UInt128.MaxValue)
                    .Select(range => new AddressRange(range.Last + 1, range.Last + 1, range.IsIPv6))
            )
            .DistinctBy(address => $"{address.IsIPv6} {address.First}")
            .OrderBy(address => address.IsIPv6)
            .ThenBy(address => address.First)
            .ToList();
        foreach (AddressRange address in addresses)
        {
            int number = replacedAddresses.Count + 1;
            string replacement = address.IsIPv6
                ? $"fd00::{number >> 16:x}:{number & 65535:x}"
                : $"10.{number >> 16}.{(number >> 8) & 255}.{number & 255}";
            replacedAddresses.Add(new ReplacedAddress(address.First, address.IsIPv6, replacement));
        }
        return replacedAddresses;
    }

    /// Keeps whether it is an IPv4 or an IPv6 address, since rules are for one of them.
    private string RedactPublicIP(string publicIP)
    {
        string hiddenIP = Hide("address", publicIP);
        List<AddressRange> address = AddressRange.Parse(publicIP);
        if (address.Count == 0)
        {
            return hiddenIP;
        }
        // Both blocks are reserved, so nobody on the internet has such an address.
        byte[] digits = Convert.FromHexString(hiddenIP[^6..]);
        return address[0].IsIPv6
            ? $"2001:db8::{digits[0]:x}:{digits[1]:x}:{digits[2]:x}"
            : $"240.{digits[0]}.{digits[1]}.{digits[2]}";
    }

    private string RedactPrivateIP(string privateIP)
    {
        List<AddressRange> address = AddressRange.Parse(privateIP);
        return address.Count == 0 ? Hide("address", privateIP) : ReplaceRange(address[0]);
    }

    private string ReplaceRange(AddressRange range)
    {
        List<ReplacedAddress> sameFamily = range.IsIPv6 ? _replacedIPv6 : _replacedIPv4;
        int firstIndex = CountBefore(sameFamily, range.First);
        int endIndex = CountBefore(sameFamily, range.Last);
        if (endIndex < sameFamily.Count && sameFamily[endIndex].Address == range.Last)
        {
            endIndex++;
        }
        string first = sameFamily[firstIndex].Replacement;
        string last = sameFamily[endIndex - 1].Replacement;
        return first == last ? first : $"{first}-{last}";
    }

    private static int CountBefore(List<ReplacedAddress> sortedAddresses, UInt128 address)
    {
        int lowest = 0;
        int highest = sortedAddresses.Count;
        while (lowest < highest)
        {
            int middle = (lowest + highest) / 2;
            if (sortedAddresses[middle].Address < address)
            {
                lowest = middle + 1;
            }
            else
            {
                highest = middle;
            }
        }
        return lowest;
    }

    private string RedactDestination(string destination)
    {
        if (destination.StartsWith('/'))
        {
            return RedactID(destination);
        }
        List<AddressRange> ranges = AddressRange.Parse(destination);
        // Names such as “*” and service tags are the same in every tenant.
        bool isName = ranges.Count != 1;
        if (isName)
        {
            return destination;
        }
        string? wideRange = DescribeWideRange(ranges);
        return wideRange is "0.0.0.0/0" or "::/0" ? wideRange : ReplaceRange(ranges[0]);
    }

    /// Keeps the shape of an ID, because scopes are worked out from it.
    private string RedactID(string nodeID)
    {
        if (nodeID is CloudIDs.RootScope or CloudIDs.Internet)
        {
            return nodeID;
        }
        if (nodeID.StartsWith("graph-permission:"))
        {
            return nodeID;
        }
        if (nodeID.StartsWith("directory-role:"))
        {
            return RedactDirectoryRoleID(nodeID);
        }
        if (!nodeID.StartsWith('/'))
        {
            string prefix = nodeID.Split(':')[0];
            return $"{prefix}:{Hide(prefix, nodeID)}";
        }
        // Azure IDs alternate between a type and a name. Only “providers” is followed by a namespace
        // instead of a name. Names are free text, so how a name looks says nothing about what it is.
        string[] segments = nodeID.Split('/');
        int index = 1;
        while (index < segments.Length - 1)
        {
            if (segments[index] != "providers")
            {
                segments[index + 1] = Hide("id", segments[index + 1]);
            }
            index += 2;
        }
        return string.Join('/', segments);
    }

    /// Microsoft's own roles have the same ID in every tenant, unlike custom roles and scopes.
    private string RedactDirectoryRoleID(string nodeID)
    {
        string[] roleAndScope = nodeID.Split(CloudIDs.LimitedRoleMarker, 2);
        string roleID = _customRoleIDs.Contains(nodeID)
            ? "directory-role:" + Hide("role", roleAndScope[0])
            : roleAndScope[0];
        return roleAndScope.Length == 1
            ? roleID
            : roleID + CloudIDs.LimitedRoleMarker + Hide("scope", roleAndScope[1]);
    }

    private string Hide(string kind, string realValue)
    {
        byte[] hash = HMACSHA256.HashData(_hashKey, Encoding.UTF8.GetBytes(realValue.ToLowerInvariant()));
        return $"{kind}-{Convert.ToHexStringLower(hash)[..10]}";
    }

    [GeneratedRegex("'[^']*'")]
    private static partial Regex QuotedText();

    [GeneratedRegex("(?<=CustomSecurityAttributes/Id:|tags:)[^\\]<]+", RegexOptions.IgnoreCase)]
    private static partial Regex TagOrAttributeName();

    [GeneratedRegex("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")]
    private static partial Regex ObjectID();

    private class ReplacedAddress
    {
        public UInt128 Address { get; }
        public bool IsIPv6 { get; }
        public string Replacement { get; }

        public ReplacedAddress(UInt128 address, bool isIPv6, string replacement)
        {
            Address = address;
            IsIPv6 = isIPv6;
            Replacement = replacement;
        }
    }
}
