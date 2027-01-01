using System.Net;
using System.Net.Sockets;

namespace EZCloudMap.Core.Models;

/// A run of IP addresses. Rules are compared by the addresses they cover, not by how they are
/// written, because 0.0.0.0/1 and 128.0.0.0/1 together are the whole internet.
public class AddressRange
{
    private const double ShareThatCountsAsEveryone = 0.5;
    private static readonly List<string> EveryAddressNames = ["*", "any", "internet"];
    private static readonly AddressRange EveryIPv4 = new(0, uint.MaxValue, false);
    private static readonly AddressRange EveryIPv6 = new(0, UInt128.MaxValue, true);

    // 2000::/3, the only IPv6 addresses handed out on the internet.
    private static readonly AddressRange PublicIPv6 = new(UInt128.One << 125, (UInt128.One << 126) - 1, true);

    public UInt128 First { get; }
    public UInt128 Last { get; }
    public bool IsIPv6 { get; }

    public AddressRange(UInt128 first, UInt128 last, bool isIPv6)
    {
        First = first;
        Last = last;
        IsIPv6 = isIPv6;
    }

    public static AddressRange GetInternet(bool isIPv6)
    {
        return isIPv6 ? PublicIPv6 : EveryIPv4;
    }

    /// Reads an address, a prefix, a first-last pair or a name for every address. Anything else,
    /// such as a service tag, gives an empty list.
    public static List<AddressRange> Parse(string addressText)
    {
        string trimmedText = addressText.Trim();
        if (EveryAddressNames.Contains(trimmedText, StringComparer.OrdinalIgnoreCase))
        {
            return [EveryIPv4, EveryIPv6];
        }
        string[] bounds = trimmedText.Split('-');
        string[] prefix = trimmedText.Split('/');
        if (bounds.Length == 2)
        {
            return ParseBounds(bounds[0], bounds[1]);
        }
        return prefix.Length == 2
            ? ParsePrefix(prefix[0], prefix[1])
            : ParseBounds(trimmedText, trimmedText);
    }

    public static List<AddressRange> Subtract(List<AddressRange> ranges, List<AddressRange> removedRanges)
    {
        List<AddressRange> remaining = ranges;
        foreach (AddressRange removed in removedRanges)
        {
            remaining = remaining.SelectMany(range => range.Without(removed)).ToList();
        }
        return remaining;
    }

    public static List<AddressRange> Intersect(List<AddressRange> ranges, List<AddressRange> otherRanges)
    {
        return Subtract(ranges, Subtract(ranges, otherRanges));
    }

    /// True when half of the internet or more is covered, so a few blocked addresses don't make an
    /// open door look closed.
    public static bool CoversInternet(List<AddressRange> ranges)
    {
        return GetInternetShare(ranges, false) >= ShareThatCountsAsEveryone
            || GetInternetShare(ranges, true) >= ShareThatCountsAsEveryone;
    }

    public static double GetInternetShare(List<AddressRange> ranges, bool isIPv6)
    {
        AddressRange internet = GetInternet(isIPv6);
        List<AddressRange> uncovered = Subtract([internet], ranges);
        return 1 - uncovered.Sum(range => range.Size) / internet.Size;
    }

    private double Size
    {
        get { return (double)(Last - First) + 1; }
    }

    private List<AddressRange> Without(AddressRange removed)
    {
        if (removed.IsIPv6 != IsIPv6 || removed.Last < First || removed.First > Last)
        {
            return [this];
        }
        List<AddressRange> remaining = [];
        if (removed.First > First)
        {
            remaining.Add(new AddressRange(First, removed.First - 1, IsIPv6));
        }
        if (removed.Last < Last)
        {
            remaining.Add(new AddressRange(removed.Last + 1, Last, IsIPv6));
        }
        return remaining;
    }

    private static List<AddressRange> ParseBounds(string firstText, string lastText)
    {
        IPAddress? firstAddress = ParseAddress(firstText);
        IPAddress? lastAddress = ParseAddress(lastText);
        if (firstAddress == null || lastAddress?.AddressFamily != firstAddress.AddressFamily)
        {
            return [];
        }
        UInt128 first = ToNumber(firstAddress);
        UInt128 last = ToNumber(lastAddress);
        return first > last
            ? []
            : [new AddressRange(first, last, firstAddress.AddressFamily == AddressFamily.InterNetworkV6)];
    }

    private static List<AddressRange> ParsePrefix(string addressText, string lengthText)
    {
        IPAddress? address = ParseAddress(addressText);
        if (address == null || !int.TryParse(lengthText, out int prefixLength))
        {
            return [];
        }
        bool isIPv6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        int freeBits = (isIPv6 ? 128 : 32) - prefixLength;
        if (prefixLength < 0 || freeBits < 0)
        {
            return [];
        }
        // Shifting by all 128 bits does nothing in .NET, so the whole space has its own case.
        UInt128 freeMask = freeBits == 128 ? UInt128.MaxValue : (UInt128.One << freeBits) - 1;
        UInt128 first = ToNumber(address) & ~freeMask;
        return [new AddressRange(first, first | freeMask, isIPv6)];
    }

    private static IPAddress? ParseAddress(string addressText)
    {
        // .NET also accepts a bare number as an address, which no Azure rule means that way.
        bool looksLikeAddress = addressText.Contains('.') || addressText.Contains(':');
        return looksLikeAddress && IPAddress.TryParse(addressText.Trim(), out IPAddress? address)
            ? address
            : null;
    }

    private static UInt128 ToNumber(IPAddress address)
    {
        UInt128 number = 0;
        foreach (byte addressByte in address.GetAddressBytes())
        {
            number = (number << 8) | addressByte;
        }
        return number;
    }
}
