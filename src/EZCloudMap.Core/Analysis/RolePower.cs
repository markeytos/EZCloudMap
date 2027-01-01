using System.Text.RegularExpressions;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

public enum AccessLevel
{
    None,
    Change,
    ReadData,
    TakeOver,
}

/// What holding a role lets someone do to one target.
public class RolePower
{
    public const string AssignRoles = "microsoft.authorization/roleassignments/write";

    public AccessLevel Level { get; }
    public string Description { get; }

    public RolePower(AccessLevel level, string description)
    {
        Level = level;
        Description = description;
    }

    public static readonly RolePower Nothing = new(AccessLevel.None, "can only view settings");

    public static RolePower Get(CloudNode? role, CloudNode target, bool hasCondition = false)
    {
        if (role == null)
        {
            return new RolePower(AccessLevel.Change, "has an unknown role");
        }
        string? resourceType = target.GetSetting(SettingNames.ResourceType);
        List<RolePower> powers = GetDataPowers(role, target);
        powers.AddRange(
            WayIn
                .All.Where(way =>
                    !way.IsDataAction
                    && way.ResourceType == resourceType
                    && way.IsOpenOn(target)
                    && AllowsAction(role, way.Action)
                )
                .Select(way => new RolePower(way.Level, way.Description))
        );
        if (resourceType == null && OpensResources(role))
        {
            powers.Add(new RolePower(AccessLevel.ReadData, "reaches data or machines in it"));
        }
        string writeAction =
            resourceType == null
                ? "microsoft.resources/subscriptions/resourcegroups/write"
                : resourceType + "/write";
        if (AllowsAction(role, writeAction))
        {
            // Deployments that are turned off can be turned on by whoever may change the vault.
            if (resourceType == ResourceTypes.KeyVault && AllowsAction(role, WayIn.DeployFromVault))
            {
                powers.Add(new RolePower(AccessLevel.ReadData, "can read secrets through a deployment"));
            }
            powers.Add(new RolePower(AccessLevel.Change, "can change it"));
        }
        return PickStrongest(role, powers, hasCondition);
    }

    /// What the role allows when it is given on something inside the resource, such as one container.
    public static RolePower GetInside(
        CloudNode? role,
        CloudNode resource,
        string partID,
        bool hasCondition = false
    )
    {
        if (role == null)
        {
            return new RolePower(AccessLevel.Change, "has an unknown role on part of it");
        }
        // Permissions on the resource itself, such as reading its keys, don't come with a part of it.
        string partType = GetPartType(resource, partID);
        List<RolePower> powers = GetDataPowers(role, resource, partType);
        powers.AddRange(
            WayIn
                .All.Where(way =>
                    !way.IsDataAction
                    && way.WorksInside
                    && way.Action.StartsWith(partType + "/", StringComparison.Ordinal)
                    && way.IsOpenOn(resource)
                    && AllowsAction(role, way.Action)
                )
                .Select(way => new RolePower(way.Level, way.Description))
        );
        if (AllowsAction(role, partType + "/write"))
        {
            powers.Add(new RolePower(AccessLevel.Change, "can change it"));
        }
        RolePower strongest = PickStrongest(role, powers, hasCondition);
        return strongest.Level == AccessLevel.None
            ? strongest
            : new RolePower(strongest.Level, strongest.Description + ", in part of it");
    }

    private static RolePower PickStrongest(CloudNode role, List<RolePower> powers, bool hasCondition)
    {
        bool isLimited = hasCondition || role.GetSetting(SettingNames.Condition) != null;
        if (AllowsAction(role, AssignRoles))
        {
            // We don't evaluate conditions. They usually name the few roles the holder may give out.
            powers.Insert(
                0,
                isLimited
                    ? new RolePower(AccessLevel.Change, "can give out some roles")
                    : new RolePower(AccessLevel.TakeOver, "can let itself in")
            );
        }
        // MaxBy keeps the first of equals, so the order of the list decides between them.
        RolePower strongest = powers.MaxBy(power => power.Level) ?? Nothing;
        return hasCondition && strongest.Level >= AccessLevel.ReadData
            ? new RolePower(strongest.Level, strongest.Description + ", with a condition")
            : strongest;
    }

    private static List<RolePower> GetDataPowers(CloudNode role, CloudNode resource, string? partType = null)
    {
        string? resourceType = resource.GetSetting(SettingNames.ResourceType);
        if (resourceType == null)
        {
            return [];
        }
        // In storage and vaults, a part holds one kind of data. Messages belong to the whole namespace type.
        bool isPartOfOneKind =
            partType != null && resourceType is ResourceTypes.StorageAccount or ResourceTypes.KeyVault;
        List<RolePower> powers = WayIn
            .All.Where(way =>
                way.IsDataAction
                && way.ResourceType == resourceType
                && way.IsOpenOn(resource)
                && (!isPartOfOneKind || way.Action.StartsWith(partType + "/", StringComparison.Ordinal))
                && AllowsData(role, way.Action)
            )
            .Select(way => new RolePower(way.Level, way.Description))
            .ToList();
        if (powers.Count > 0 || !HasDataActionsFor(role, resourceType))
        {
            return powers;
        }
        // Microsoft keeps adding data roles. One we don't know must not look harmless.
        if (resourceType != ResourceTypes.KeyVault)
        {
            powers.Add(new RolePower(AccessLevel.ReadData, "can work with its data"));
        }
        else if (resource.IsSettingTrue(SettingNames.RbacAuthorization))
        {
            powers.Add(new RolePower(AccessLevel.Change, "works with its contents"));
        }
        return powers;
    }

    private static bool HasDataActionsFor(CloudNode role, string resourceType)
    {
        string providerWildcard = resourceType.Split('/')[0] + "/*";
        List<string> excluded = role.GetList(SettingNames.NotDataActions);
        return role.GetList(SettingNames.DataActions)
            .Where(pattern => !excluded.Any(exclusion => Matches(exclusion, pattern)))
            // Names and dates of what is in a vault aren't its contents.
            .Where(pattern =>
                resourceType != ResourceTypes.KeyVault
                || !(IsReadOnly(pattern) || pattern.EndsWith("/readmetadata/action", StringComparison.OrdinalIgnoreCase))
            )
            .Any(pattern =>
                pattern == "*"
                || pattern.StartsWith(providerWildcard, StringComparison.OrdinalIgnoreCase)
                || pattern.StartsWith(resourceType + "/", StringComparison.OrdinalIgnoreCase)
            );
    }

    /// Whether holding the role on a subscription or group opens any kind of resource there.
    private static bool OpensResources(CloudNode role)
    {
        return WayIn.All.Any(way =>
            way.Level >= AccessLevel.ReadData
            && (way.IsDataAction
                ? AllowsData(role, way.Action)
                // Plain Reader matches these few. Calling it more than view-only here would drown the rest.
                : !IsReadOnly(way.Action) && AllowsAction(role, way.Action))
        );
    }

    /// Such as microsoft.storage/storageaccounts/blobservices/containers for one container.
    private static string GetPartType(CloudNode resource, string partID)
    {
        List<string> segments = partID[resource.ID.Length..]
            .Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Where((_, index) => index % 2 == 0)
            .ToList();
        return string.Join('/', segments.Prepend(resource.GetSetting(SettingNames.ResourceType)));
    }

    private static bool IsReadOnly(string action)
    {
        return action.EndsWith("/read", StringComparison.OrdinalIgnoreCase);
    }

    public static RolePower ForAccessPolicy(string permissions)
    {
        List<string> allowed = permissions.Split(' ').ToList();
        List<string> secretReads = ["secrets/get", "secrets/all", "secrets/backup"];
        List<string> keyUses = ["keys/all", "keys/decrypt", "keys/unwrapkey", "keys/sign"];
        if (allowed.Any(secretReads.Contains))
        {
            return new RolePower(AccessLevel.ReadData, "reads secrets");
        }
        return allowed.Any(keyUses.Contains)
            ? new RolePower(AccessLevel.ReadData, "uses keys")
            : new RolePower(AccessLevel.Change, "lists or manages contents");
    }

    public static bool AllowsAction(CloudNode role, string action)
    {
        return IsAllowed(
            role.GetList(SettingNames.Actions),
            role.GetList(SettingNames.NotActions),
            action
        );
    }

    public static bool AllowsData(CloudNode role, string dataAction)
    {
        return IsAllowed(
            role.GetList(SettingNames.DataActions),
            role.GetList(SettingNames.NotDataActions),
            dataAction
        );
    }

    private static bool IsAllowed(List<string> allowed, List<string> excluded, string action)
    {
        return allowed.Any(pattern => Matches(pattern, action))
            && !excluded.Any(pattern => Matches(pattern, action));
    }

    private static bool Matches(string pattern, string action)
    {
        if (!pattern.Contains('*'))
        {
            return string.Equals(pattern, action, StringComparison.OrdinalIgnoreCase);
        }
        string expression = "^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$";
        return Regex.IsMatch(action, expression, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }
}
