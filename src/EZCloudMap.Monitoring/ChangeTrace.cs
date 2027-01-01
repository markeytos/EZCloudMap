using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Monitoring;

/// What one change looks like in the logs.
public class ChangeTrace
{
    private const string AssignmentSegment = "/providers/microsoft.authorization/";

    // The scan gives these its own IDs, because Azure's are long or not unique.
    private static readonly Dictionary<string, string> AzureSegmentsByScanSegment = new()
    {
        ["/sentinel-rule/"] = "/providers/microsoft.securityinsights/alertrules/",
        ["/sentinel-automation/"] = "/providers/microsoft.securityinsights/automationrules/",
        ["/diagnostic-setting/"] = "/providers/microsoft.insights/diagnosticsettings/",
        ["/defender/"] = "/providers/microsoft.security/pricings/",
    };

    // A change to one of these shows up in the scan as a setting of the resource it belongs to.
    private static readonly List<string> ChildTypesWithSettings =
    [
        "accesspolicies", "administrators", "azureadonlyauthentications", "config", "firewallrules",
        "securityrules", "subnets", "virtualnetworkpeerings", "blobservices", "agentpools",
    ];

    private readonly CloudEdge? _edge;
    private readonly bool _isAdded;
    private readonly bool _isSetting;

    // All of these have to be in an Entra log entry before it counts.
    private readonly List<string> _entraIDs = [];
    private readonly string? _credentialID;
    private readonly string? _customRoleID;
    private readonly string? _changedSetting;

    public string ChangeKey { get; }
    public bool IsInEntra { get; }
    public string AzureID { get; } = "";
    public string? WhyNotTraceable { get; }

    public ChangeTrace(TenantChange change, CloudEdge? edge)
    {
        ChangeKey = change.Key;
        _edge = edge;
        _isAdded = change.Key[0] == '+';
        string[] keyParts = change.Key[1..].Split('|');
        _isSetting = edge == null ? keyParts.Length > 1 : change.Key.Length > edge.Key.Length + 1;
        _changedSetting = edge == null && _isSetting ? keyParts[1] : null;
        string itemID = edge == null ? keyParts[0] : GetChangedItem(edge);
        if (itemID.StartsWith("role:", StringComparison.Ordinal))
        {
            // Azure roles have no log of their own, so look where the role is used.
            _customRoleID = GetSearchText(itemID);
            itemID = change.NodeID;
        }
        IsInEntra = !itemID.StartsWith('/');
        if (!IsInEntra)
        {
            AzureID = AzureSegmentsByScanSegment.Aggregate(
                itemID,
                (azureID, segments) => azureID.Replace(segments.Key, segments.Value)
            );
            bool isMachineExposure =
                _isSetting
                && keyParts[1] == "exposure"
                && ResourceTypes.Machines.Any(machineType =>
                    itemID.Contains($"/{machineType}/", StringComparison.OrdinalIgnoreCase)
                );
            WhyNotTraceable = isMachineExposure
                ? "A machine opens up through its address or network rules, so look there for who did it."
                : null;
        }
        else if (edge != null)
        {
            _entraIDs = [GetSearchText(edge.From), GetSearchText(edge.To)];
        }
        else if (itemID.StartsWith("credential:", StringComparison.Ordinal))
        {
            _credentialID = GetSearchText(itemID);
        }
        else
        {
            _entraIDs = [GetSearchText(itemID)];
        }
    }

    /// For a resource, the log says that it was changed, but not which setting.
    public bool IsExactInLog()
    {
        return !_isSetting && (_edge == null || IsInEntra || _edge.Kind == EdgeKinds.Role);
    }

    public bool IsLeftBy(LogEntry entry)
    {
        if (WhyNotTraceable != null)
        {
            return false;
        }
        if (IsInEntra)
        {
            return IsLeftInEntra(entry);
        }
        if (_customRoleID != null)
        {
            return entry.Operation == "microsoft.authorization/roledefinitions/write"
                && entry.ResourceID.EndsWith($"{AssignmentSegment}roledefinitions/{_customRoleID}");
        }
        return _edge?.Kind == EdgeKinds.Role ? IsRoleAssignment(entry, _edge) : IsResourceChange(entry);
    }

    private bool IsRoleAssignment(LogEntry entry, CloudEdge assignment)
    {
        string operation = assignment.State == CloudEdge.EligibleState
            ? "roleeligibilityschedulerequests/write"
            : $"roleassignments/{(_isAdded ? "write" : "delete")}";
        string? roleID = assignment.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID);
        return entry.Operation == $"microsoft.authorization/{operation}"
            && entry.PrincipalID == GetSearchText(assignment.From)
            && roleID != null
            && entry.RoleID == GetSearchText(roleID)
            && entry.ResourceID.Split(AssignmentSegment)[0] == AzureID.TrimEnd('/');
    }

    private bool IsResourceChange(LogEntry entry)
    {
        bool isDelete = entry.Operation.EndsWith("/delete", StringComparison.Ordinal);
        bool isWrite = entry.Operation.EndsWith("/write", StringComparison.Ordinal);
        if (_edge == null && !_isSetting)
        {
            return entry.ResourceID == AzureID && (_isAdded ? isWrite : isDelete);
        }
        return (isWrite || isDelete) && HoldsSettings(entry.ResourceID);
    }

    private bool HoldsSettings(string loggedID)
    {
        if (loggedID == AzureID)
        {
            return true;
        }
        if (!loggedID.StartsWith(AzureID + "/", StringComparison.Ordinal))
        {
            return false;
        }
        string[] childSegments = loggedID[(AzureID.Length + 1)..].Split('/');
        return childSegments.Length <= 2 && ChildTypesWithSettings.Contains(childSegments[0]);
    }

    private bool IsLeftInEntra(LogEntry entry)
    {
        if (_credentialID != null)
        {
            // Every update lists all credentials of the app, so only the difference counts.
            bool wasThere = entry.OldValues.Contains(_credentialID);
            bool isThere = entry.NewValues.Contains(_credentialID);
            return _isAdded ? isThere && !wasThere : wasThere && !isThere;
        }
        List<string> verbs = _changedSetting switch
        {
            // “Update user” also stands for any other edit, and enabling an account has its own name.
            SettingNames.Enabled =>
            [
                "Enable account", "Disable account", "Update application", "Update service principal",
            ],
            // Conditional Access policies have a state too, and that one is edited.
            SettingNames.State when ChangeKey.StartsWith("+entra:", StringComparison.Ordinal) =>
                ChangeKey.Contains($"|{EntraCollector.DeletedState}|", StringComparison.Ordinal)
                    ? ["Delete", "Remove service principal"]
                // An account can come back disabled, and be enabled later.
                : ChangeKey.Contains("|enabled|", StringComparison.Ordinal) ? ["Restore", "Enable account"]
                : ["Restore"],
            _ when _isSetting => ["Update"],
            _ when _isAdded => ["Add", "Create"],
            _ => ["Remove", "Delete", "Hard delete"],
        };
        string everything = string.Join('\n', entry.TargetIDs, entry.OldValues, entry.NewValues);
        // “Remove service principal credentials” is not the same as “Remove service principal”.
        bool isForCredential = entry.Operation.EndsWith(" credentials", StringComparison.OrdinalIgnoreCase);
        return !isForCredential
            && verbs.Any(verb => entry.Operation.StartsWith(verb, StringComparison.OrdinalIgnoreCase))
            && _entraIDs.All(everything.Contains);
    }

    private static string GetChangedItem(CloudEdge edge)
    {
        return edge.Kind is EdgeKinds.RunsAs or EdgeKinds.Peering or EdgeKinds.PrivateLink
            ? edge.From
            : edge.To;
    }

    private static string GetSearchText(string nodeID)
    {
        string plainID = nodeID.Split(':').Last().Replace("/limited", "").ToLowerInvariant();
        // User.Read is also the start of User.Read.All, so look for it with the quotes around it.
        return nodeID.StartsWith("graph-permission:", StringComparison.Ordinal) ? $"\"{plainID}\"" : plainID;
    }
}
