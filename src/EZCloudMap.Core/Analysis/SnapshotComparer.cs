using EZCloudMap.Core.Analysis.Checks;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// Lists what differs between an approved baseline and a newer snapshot. Something that is missing
/// only counts as removed when the area it belongs to was read completely, so a scan that lost a
/// permission never looks like a clean-up. Ask GetAreasNotCompared which areas that leaves out.
public class SnapshotComparer
{
    private static readonly List<string> IgnoredNodeTypes =
    [
        NodeTypes.LogTable, NodeTypes.RoleDefinition, NodeTypes.DirectoryRole, NodeTypes.GraphPermission,
        NodeTypes.User, NodeTypes.Group, NodeTypes.UnknownPrincipal, NodeTypes.ManagedIdentity,
        NodeTypes.RootScope,
    ];

    private static readonly ScanPlace ResourceList = new(ScanAreas.Resources, null);

    private readonly TenantGraph _baseline;
    private readonly TenantGraph _current;

    // Only set while looking for changes to things that are newer than the approved baseline.
    private readonly TenantGraph? _approvedBaseline;
    private readonly List<TenantChange> _changes = [];
    private ScanPlace _comparedPlace = ResourceList;

    private SnapshotComparer(TenantGraph baseline, TenantGraph current, TenantGraph? approvedBaseline = null)
    {
        _baseline = baseline;
        _current = current;
        _approvedBaseline = approvedBaseline;
    }

    public static List<TenantChange> Compare(TenantGraph baseline, TenantGraph current)
    {
        SnapshotComparer comparer = new(baseline, current);
        comparer.CompareEdges();
        comparer.CompareNodes();
        return comparer.GetSortedChanges();
    }

    /// The baseline can't say what changed about something that it doesn't contain, such as who joined
    /// a group after that group got its first role. The scan before this one can.
    public static List<TenantChange> CompareNewerItems(
        TenantGraph approvedBaseline,
        TenantGraph previous,
        TenantGraph current
    )
    {
        SnapshotComparer comparer = new(previous, current, approvedBaseline);
        comparer.CompareEdges();
        comparer.CompareNodes();
        return comparer.GetSortedChanges();
    }

    /// What was deleted and restored since the baseline looks the same as in the baseline, so this needs
    /// the changes that were open before this scan and no longer are.
    public static List<TenantChange> FindRestored(
        List<string> closedChangeKeys,
        TenantGraph baseline,
        TenantGraph current
    )
    {
        SnapshotComparer comparer = new(baseline, current);
        foreach (string changeKey in closedChangeKeys)
        {
            if (FindRestoredPrincipal(changeKey, current) is { } principal)
            {
                comparer._comparedPlace = FindPlace(principal);
                comparer.AddRestored(principal);
            }
        }
        return comparer.GetSortedChanges();
    }

    /// The user, group or app that this change says was deleted, if this scan found it again.
    public static CloudNode? FindRestoredPrincipal(string changeKey, TenantGraph current)
    {
        List<string> keyParts = changeKey.TrimStart('+').Split('|').ToList();
        bool wasDeletion =
            keyParts.ElementAtOrDefault(1) == SettingNames.State
            && keyParts.ElementAtOrDefault(2) == EntraCollector.DeletedState;
        CloudNode? principal = wasDeletion ? current.Find(keyParts[0]) : null;
        bool isFound =
            EntraCollector.IsResolved(principal)
            && principal!.GetSetting(SettingNames.State) != EntraCollector.DeletedState;
        return isFound ? principal : null;
    }

    private List<TenantChange> GetSortedChanges()
    {
        return _changes
            .OrderByDescending(change => change.Severity)
            .ThenBy(change => change.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// The areas that one of the two scans could not read in full, where a change can go unseen.
    public static List<string> GetAreasNotCompared(Snapshot baseline, Snapshot current)
    {
        return baseline
            .Coverage.Concat(current.Coverage)
            .Select(coverage => coverage.Area)
            .Distinct()
            .Where(area => !baseline.IsAreaComplete(area) || !current.IsAreaComplete(area))
            .Order(StringComparer.Ordinal)
            .ToList();
    }

    private void CompareEdges()
    {
        ILookup<string, CloudEdge> baselineEdges = _baseline.Snapshot.Edges.ToLookup(edge => edge.Key);
        HashSet<string> currentKeys = _current.Snapshot.Edges.Select(edge => edge.Key).ToHashSet();
        HashSet<string> approvedKeys =
            _approvedBaseline?.Snapshot.Edges.Select(edge => edge.Key).ToHashSet() ?? [];
        foreach (CloudEdge edge in _current.Snapshot.Edges.Where(edge => !approvedKeys.Contains(edge.Key)))
        {
            _comparedPlace = FindPlace(edge, _current);
            CloudEdge? earlierEdge = baselineEdges[edge.Key].FirstOrDefault();
            if (earlierEdge != null)
            {
                CompareEdgeSettings(earlierEdge, edge);
            }
            // If this area could not be read at baseline time, "new" only means "newly visible".
            else if (
                !IsPartOfNewItem(edge, _baseline)
                && _comparedPlace.WasReadBy(_baseline.Snapshot)
                && (_approvedBaseline == null || IsPartOfNewItem(edge, _approvedBaseline))
            )
            {
                AddEdgeChange(edge, _current, isAdded: true);
            }
        }
        if (_approvedBaseline != null)
        {
            // Access that came after the baseline and is gone again is back to what was approved.
            return;
        }
        foreach (CloudEdge edge in _baseline.Snapshot.Edges.Where(edge => !currentKeys.Contains(edge.Key)))
        {
            _comparedPlace = FindPlace(edge, _baseline);
            if (!IsPartOfNewItem(edge, _current) && _comparedPlace.WasReadBy(_current.Snapshot))
            {
                AddEdgeChange(edge, _baseline, isAdded: false);
            }
        }
    }

    private void CompareEdgeSettings(CloudEdge before, CloudEdge after)
    {
        string from = _current.GetName(after.From);
        string to = _current.GetName(after.To);
        string? oldCondition = before.Settings.GetValueOrDefault(SettingNames.Condition);
        string? newCondition = after.Settings.GetValueOrDefault(SettingNames.Condition);
        if (after.Kind == EdgeKinds.Role && oldCondition != newCondition)
        {
            bool isStricter = oldCondition == null;
            string verb = "was changed on";
            if (oldCondition == null)
            {
                verb = "was added to";
            }
            else if (newCondition == null)
            {
                verb = "was removed from";
            }
            AddChange($"{after.Key}|{SettingNames.Condition}|{newCondition}", true,
                isStricter ? Severity.Low : Severity.High, ChangeTopic.AzureRole,
                $"The condition {verb} the role {after.Label} of {from} on {to}",
                $"Was {oldCondition ?? "not set"}, now {newCondition ?? "not set"}.", after.To);
        }
        if (after.Kind == EdgeKinds.AccessPolicy)
        {
            List<string> oldPermissions = GetPermissions(before);
            List<string> newPermissions = GetPermissions(after);
            List<string> added = newPermissions.Except(oldPermissions).ToList();
            List<string> removed = oldPermissions.Except(newPermissions).ToList();
            if (added.Count > 0 || removed.Count > 0)
            {
                AddChange($"{after.Key}|{SettingNames.Permissions}|{string.Join(' ', newPermissions)}", true,
                    added.Count > 0 ? Severity.High : Severity.Low, ChangeTopic.DataAccess,
                    $"{from} can now do {(added.Count > 0 ? "more" : "less")} in {to}",
                    $"Access policy. {DescribeLists(added, removed)}", after.To);
            }
        }
    }

    private static List<string> GetPermissions(CloudEdge accessPolicy)
    {
        string permissions = accessPolicy.Settings.GetValueOrDefault(SettingNames.Permissions) ?? "";
        return permissions.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
    }

    /// Members are only read for groups that hold access. When a group gets its first role, or loses
    /// its last one, that role is the change, not every member it already had. The same goes for a group
    /// that was deleted or restored.
    private static bool IsPartOfNewItem(CloudEdge edge, TenantGraph otherGraph)
    {
        return edge.Kind is (EdgeKinds.Member or EdgeKinds.Owner)
            && (
                otherGraph.Find(edge.To) is not { } otherItem
                || otherItem.GetSetting(SettingNames.State) == EntraCollector.DeletedState
            );
    }

    private void AddEdgeChange(CloudEdge edge, TenantGraph graph, bool isAdded)
    {
        string from = graph.GetName(edge.From);
        string to = graph.GetName(edge.To);
        CloudNode? target = graph.Find(edge.To);
        switch (edge.Kind)
        {
            case EdgeKinds.Role:
                string held = edge.State == CloudEdge.EligibleState ? "can now activate" : "became";
                AddChange(edge.Key, isAdded, GetRoleSeverity(edge, graph), ChangeTopic.AzureRole,
                    isAdded ? $"{from} {held} {edge.Label} of {to}" : $"{from} is no longer {edge.Label} of {to}",
                    "Azure role assignment", edge.To);
                break;
            case EdgeKinds.DirectoryRole:
                AddChange(edge.Key, isAdded, GetDirectoryAccessSeverity(target),
                    ChangeTopic.EntraRole,
                    isAdded ? $"{from} was given the Entra role {to}" : $"{from} lost the Entra role {to}",
                    target?.GetSetting(SettingNames.DirectoryScope) is { } directoryScope
                        ? $"Entra role assignment, only over {directoryScope}"
                        : "Entra role assignment",
                    edge.From);
                break;
            case EdgeKinds.GraphPermission:
                AddChange(edge.Key, isAdded, GetDirectoryAccessSeverity(target),
                    ChangeTopic.AppPermission,
                    isAdded ? $"{from} was granted {to}" : $"{from} lost {to}",
                    "Microsoft Graph permission", edge.From);
                break;
            case EdgeKinds.Member:
                bool isGuest = graph.Find(edge.From)?.GetSetting(SettingNames.UserType) == "Guest";
                AddChange(edge.Key, isAdded, isGuest ? Severity.High : Severity.Medium, ChangeTopic.GroupMember,
                    isAdded ? $"{from} joined {to}" : $"{from} left {to}",
                    $"{to} holds roles, directly or through another group. Azure itself shows no change.", edge.To);
                break;
            case EdgeKinds.Owner:
                AddChange(edge.Key, isAdded, Severity.High,
                    target?.Type == NodeTypes.Group ? ChangeTopic.GroupMember : ChangeTopic.AppCredential,
                    isAdded ? $"{from} became an owner of {to}" : $"{from} no longer owns {to}",
                    "An owner can add members or credentials.", edge.To);
                break;
            case EdgeKinds.AccessPolicy:
                AddChange(edge.Key, isAdded, Severity.High, ChangeTopic.DataAccess,
                    isAdded ? $"{from} was added to the access policies of {to}" : $"{from} was removed from the access policies of {to}",
                    "Gives access to a vault without any role assignment.", edge.To);
                break;
            case EdgeKinds.RunsAs:
                AddChange(edge.Key, isAdded, Severity.Medium, ChangeTopic.Resource,
                    isAdded ? $"{from} now runs as {to}" : $"{from} no longer runs as {to}",
                    "Managed identity on a resource", edge.From);
                break;
            case EdgeKinds.Peering:
                AddChange(edge.Key, isAdded, Severity.Medium, ChangeTopic.NetworkRule,
                    isAdded ? $"{from} was connected to {to}" : $"{from} was disconnected from {to}",
                    "Virtual network peering", edge.From);
                break;
            case EdgeKinds.PrivateLink:
                AddChange(edge.Key, isAdded, Severity.Low, ChangeTopic.NetworkRule,
                    isAdded ? $"{to} got a private link in {from}" : $"{to} lost its private link in {from}",
                    "Private endpoint", edge.To);
                break;
        }
    }

    private static Severity GetDirectoryAccessSeverity(CloudNode? roleOrPermission)
    {
        if (roleOrPermission == null)
        {
            return Severity.Medium;
        }
        if (TakeoverAccess.IsTakeover(roleOrPermission))
        {
            return Severity.Critical;
        }
        bool leadsToOthers =
            TakeoverAccess.ManagesGroups(roleOrPermission)
            || TakeoverAccess.ResetsPasswords(roleOrPermission)
            || TakeoverAccess.GetControlledPrincipal(roleOrPermission) != null;
        return leadsToOthers ? Severity.High : Severity.Medium;
    }

    private static Severity GetRoleSeverity(CloudEdge edge, TenantGraph graph)
    {
        CloudNode? role = graph.GetRole(edge);
        CloudNode? scope = graph.Find(edge.To);
        if (role == null || scope == null)
        {
            return Severity.Medium;
        }
        bool isWide = scope.Type is NodeTypes.RootScope or NodeTypes.ManagementGroup or NodeTypes.Subscription;
        AccessLevel level = RolePower.Get(role, scope).Level;
        if (level == AccessLevel.TakeOver)
        {
            return isWide ? Severity.Critical : Severity.High;
        }
        if (level is AccessLevel.Change or AccessLevel.ReadData)
        {
            return isWide ? Severity.High : Severity.Medium;
        }
        return role.GetList(SettingNames.DataActions).Count > 0 ? Severity.Medium : Severity.Low;
    }

    private void CompareNodes()
    {
        foreach (CloudNode node in _current.Snapshot.Nodes.Where(node => _approvedBaseline?.Find(node.ID) == null))
        {
            CloudNode? earlierNode = _baseline.Find(node.ID);
            _comparedPlace = FindPlace(node);
            if (earlierNode != null)
            {
                if (node.Type == NodeTypes.Resource)
                {
                    _comparedPlace = new ScanPlace(ScanAreas.Resources, node.ID);
                }
                CompareSettings(earlierNode, node);
            }
            else if (
                _approvedBaseline == null
                && !IgnoredNodeTypes.Contains(node.Type)
                && _comparedPlace.WasReadBy(_baseline.Snapshot)
                && !MayBeLeftOut(node, _current.Snapshot, _baseline.Snapshot)
            )
            {
                AddNodeChange(node, _current, isAdded: true);
            }
        }
        foreach (CloudNode node in _baseline.Snapshot.Nodes.Where(node => _approvedBaseline?.Find(node.ID) == null))
        {
            bool isGone = !IgnoredNodeTypes.Contains(node.Type) && _current.Find(node.ID) == null;
            if (!isGone)
            {
                continue;
            }
            _comparedPlace = FindPlace(node);
            // Deleting a group deletes everything in it. One line for the group is enough.
            bool isParentGoneToo =
                node.ParentID != null
                && _baseline.Find(node.ParentID) != null
                && _current.Find(node.ParentID) == null;
            if (
                !isParentGoneToo
                && _comparedPlace.WasReadBy(_current.Snapshot)
                && !MayBeLeftOut(node, _baseline.Snapshot, _current.Snapshot)
            )
            {
                AddNodeChange(node, _baseline, isAdded: false);
            }
        }
    }

    /// A scan leaves out an app from another tenant when it finds no access for it, which is also what
    /// happens when that access couldn't be read.
    private static bool MayBeLeftOut(CloudNode node, Snapshot scanWithIt, Snapshot scanWithoutIt)
    {
        return node.IsSettingTrue(SettingNames.ForeignApp) && scanWithoutIt.HasNewAccessGap(scanWithIt);
    }

    private void AddNodeChange(CloudNode node, TenantGraph graph, bool isAdded)
    {
        string where = graph.GetName(node.ParentID);
        string verb = isAdded ? "was added" : "was removed";
        switch (node.Type)
        {
            case NodeTypes.Subscription:
                AddChange(node.ID, isAdded, Severity.High, ChangeTopic.Resource,
                    $"The subscription {node.Name} {verb}",
                    isAdded
                        ? $"Under {where}"
                        : $"It was under {where}. Either it is gone, or EZCloudMap lost its Reader role on it.",
                    node.ID);
                break;
            case NodeTypes.ManagementGroup:
            case NodeTypes.ResourceGroup:
                AddChange(node.ID, isAdded, Severity.Low, ChangeTopic.Resource,
                    $"The group {node.Name} {verb}", $"In {where}", node.ID);
                break;
            case NodeTypes.Resource:
                string friendlyType = ResourceTypes.GetFriendlyName(node.GetSetting(SettingNames.ResourceType));
                NetworkExposure? exposure =
                    isAdded && IsNetworked(node) ? NetworkExposureFinder.Find(graph, node) : null;
                bool isOpen = exposure?.IsOpenToAnyone == true;
                Severity severity = TenantGraph.IsSensitive(node) && !isAdded ? Severity.Medium : Severity.Low;
                if (isOpen)
                {
                    severity = NetworkChecks.GetSeverityWhenOpen(exposure!);
                }
                AddChange(node.ID, isAdded, severity, ChangeTopic.Resource,
                    $"{friendlyType} {node.Name} {verb}",
                    isOpen ? $"In {where}. Any address can reach it." : $"In {where}", node.ID);
                break;
            case NodeTypes.App:
                AddChange(node.ID, isAdded, Severity.Medium, ChangeTopic.AppCredential,
                    $"The app {node.Name} {verb}", "Entra app", node.ID);
                break;
            case NodeTypes.Credential:
                string appID = graph.GetOutgoing(node.ID, EdgeKinds.Credential).FirstOrDefault()?.To ?? node.ID;
                string credentialType = node.GetSetting(SettingNames.CredentialType) ?? "credential";
                List<CloudNode> appsWithSameKey = graph.FindSharedCertificate(node.ID)?.GetOtherApps(appID) ?? [];
                if (isAdded && appsWithSameKey.Count > 0)
                {
                    string otherApps = string.Join(", ", appsWithSameKey.Select(app => app.Name));
                    AddChange(node.ID, isAdded, Severity.High, ChangeTopic.AppCredential,
                        $"{graph.GetName(appID)} got a certificate that {otherApps} also signs in with",
                        "Whoever holds its private key can sign in as all of them.", appID);
                    break;
                }
                AddChange(node.ID, isAdded, isAdded ? Severity.High : Severity.Low, ChangeTopic.AppCredential,
                    isAdded
                        ? $"{graph.GetName(appID)} got a new {credentialType} credential"
                        : $"{graph.GetName(appID)} lost a {credentialType} credential",
                    "Whoever holds it can sign in as the app.", appID);
                break;
            case NodeTypes.SentinelRule:
                AddChange(node.ID, isAdded, isAdded ? Severity.Low : Severity.High, ChangeTopic.SentinelRule,
                    $"The Sentinel rule “{node.Name}” {verb}", $"In {where}", node.ID);
                break;
            case NodeTypes.SentinelAutomation:
                bool closesIncidents = isAdded && node.IsSettingTrue(SettingNames.ClosesIncidents);
                AddChange(node.ID, isAdded, closesIncidents ? Severity.High : Severity.Low, ChangeTopic.SentinelRule,
                    closesIncidents
                        ? $"The automation “{node.Name}” now closes incidents by itself"
                        : $"The Sentinel automation “{node.Name}” {verb}",
                    $"In {where}", node.ID);
                break;
            case NodeTypes.DiagnosticSetting:
                AddChange(node.ID, isAdded, isAdded ? Severity.Low : Severity.High, ChangeTopic.Logging,
                    isAdded ? $"{where} started sending logs" : $"{where} stopped sending logs",
                    $"Diagnostic setting “{node.Name}”", node.ID);
                break;
            case NodeTypes.PolicyAssignment:
            case NodeTypes.PolicyExemption:
                bool isWeaker = (node.Type == NodeTypes.PolicyExemption) == isAdded;
                AddChange(node.ID, isAdded, isWeaker ? Severity.Medium : Severity.Low, ChangeTopic.Policy,
                    $"The policy {(node.Type == NodeTypes.PolicyExemption ? "exemption" : "assignment")} “{node.Name}” {verb}",
                    $"On {where}", node.ID);
                break;
            case NodeTypes.ResourceLock:
                AddChange(node.ID, isAdded, isAdded ? Severity.Low : Severity.Medium, ChangeTopic.Policy,
                    $"The lock “{node.Name}” {verb}", $"On {where}", node.ID);
                break;
            case NodeTypes.ConditionalAccess:
                AddChange(node.ID, isAdded, isAdded ? Severity.Low : Severity.High, ChangeTopic.EntraRole,
                    $"The Conditional Access policy “{node.Name}” {verb}", "Entra sign-in rules", node.ID);
                break;
        }
    }

    private void CompareSettings(CloudNode before, CloudNode after)
    {
        if (after.Type is (NodeTypes.RoleDefinition or NodeTypes.DirectoryRole))
        {
            CompareCustomRole(before, after);
            return;
        }
        // A firewall that one scan could not read looks like an empty one.
        bool canCompareFirewall = WasFirewallRead(before) && WasFirewallRead(after);
        // What reaches a machine is worked out from other resources, so those have to be there too.
        bool canCompareExposure =
            canCompareFirewall
            && (
                !ResourceTypes.Machines.Any(after.IsResourceType)
                || (ResourceList.WasReadBy(_baseline.Snapshot) && ResourceList.WasReadBy(_current.Snapshot))
            );
        bool hasExposureChange = false;
        if (after.Type == NodeTypes.Resource && canCompareExposure)
        {
            hasExposureChange = AddExposureChange(before, after);
        }
        foreach (string settingName in before.Settings.Keys.Union(after.Settings.Keys))
        {
            string? oldValue = before.GetSetting(settingName);
            string? newValue = after.GetSetting(settingName);
            if (string.Equals(oldValue, newValue, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            // Exposure changes are already described in plain words above.
            bool isAlreadyTold =
                hasExposureChange
                && settingName is (SettingNames.PublicNetworkAccess or SettingNames.DefaultAction);
            bool isUnknown = settingName == SettingNames.DefaultAction && !canCompareFirewall;
            if (!isAlreadyTold && !isUnknown)
            {
                AddSettingChange(before, after, settingName, oldValue, newValue);
            }
        }
        foreach (string listName in before.Lists.Keys.Union(after.Lists.Keys))
        {
            List<string> added = after.GetList(listName).Except(before.GetList(listName)).ToList();
            List<string> removed = before.GetList(listName).Except(after.GetList(listName)).ToList();
            bool isUnknown = listName == SettingNames.AllowedIPRanges && !canCompareFirewall;
            if (!isUnknown && (added.Count > 0 || removed.Count > 0))
            {
                AddListChange(after, listName, added, removed);
            }
        }
        if (before.ParentID != after.ParentID && after.Type is (NodeTypes.Subscription or NodeTypes.ManagementGroup))
        {
            AddChange($"{after.ID}|parent|{after.ParentID}", true, Severity.High, ChangeTopic.Policy,
                $"{after.Name} moved to {_current.GetName(after.ParentID)}",
                $"It was under {_baseline.GetName(before.ParentID)}, so different policies and roles now apply.",
                after.ID);
        }
    }

    private static bool WasFirewallRead(CloudNode resource)
    {
        return !ResourceTypes.HasSeparateRules.Any(resource.IsResourceType)
            || resource.GetSetting(SettingNames.DefaultAction) != null
            || resource.GetList(SettingNames.AllowedIPRanges).Count > 0;
    }

    private void CompareCustomRole(CloudNode before, CloudNode after)
    {
        // Microsoft changes its own roles all the time, and nobody here can act on that.
        List<CloudEdge> holders = _current.Snapshot.Edges
            .Where(edge => edge.To == after.ID || edge.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID) == after.ID)
            .ToList();
        if (!after.IsSettingTrue(SettingNames.CustomRole) || holders.Count == 0)
        {
            return;
        }
        // An action that a wildcard already covered is neither gained nor lost.
        List<string> gained = after.GetList(SettingNames.Actions)
            .Where(action => !RolePower.AllowsAction(before, action))
            .Concat(after.GetList(SettingNames.DataActions).Where(action => !RolePower.AllowsData(before, action)))
            .ToList();
        List<string> lost = before.GetList(SettingNames.Actions)
            .Where(action => !RolePower.AllowsAction(after, action))
            .Concat(before.GetList(SettingNames.DataActions).Where(action => !RolePower.AllowsData(after, action)))
            .ToList();
        foreach (string listName in new List<string> { SettingNames.NotActions, SettingNames.NotDataActions })
        {
            gained.AddRange(before.GetList(listName).Except(after.GetList(listName)).Select(DescribeException));
            lost.AddRange(after.GetList(listName).Except(before.GetList(listName)).Select(DescribeException));
        }
        string? oldCondition = before.GetSetting(SettingNames.Condition);
        string? newCondition = after.GetSetting(SettingNames.Condition);
        if (oldCondition != newCondition)
        {
            (oldCondition == null ? lost : gained).Add($"condition: {newCondition ?? "none"}");
        }
        if (gained.Count == 0 && lost.Count == 0)
        {
            return;
        }
        bool isEntraRole = after.Type == NodeTypes.DirectoryRole;
        Severity severity = Severity.Low;
        if (gained.Count > 0)
        {
            Severity entraSeverity = TakeoverAccess.IsTakeover(after) ? Severity.Critical : Severity.High;
            severity = isEntraRole ? entraSeverity : holders.Max(holder => GetRoleSeverity(holder, _current));
            severity = severity < Severity.Medium ? Severity.Medium : severity;
        }
        AddChange($"{after.ID}|permissions|+{string.Join(',', gained)}|-{string.Join(',', lost)}", true, severity,
            isEntraRole ? ChangeTopic.EntraRole : ChangeTopic.AzureRole,
            $"The custom role {after.Name} now allows {(gained.Count > 0 ? "more" : "less")}",
            $"{DescribeLists(gained, lost)} Identities that hold it: {holders.DistinctBy(holder => holder.From).Count()}.",
            holders[0].To);
    }

    private static string DescribeException(string action)
    {
        return $"exception for {action}";
    }

    private bool AddExposureChange(CloudNode before, CloudNode after)
    {
        NetworkExposure earlier = NetworkExposureFinder.Find(_baseline, before);
        NetworkExposure later = NetworkExposureFinder.Find(_current, after);
        bool isMoreOpen =
            (later.IsOpenToAnyone && !earlier.IsOpenToAnyone)
            || later.OpenManagementPorts.Except(earlier.OpenManagementPorts).Any();
        bool isNewlyPublicMachine =
            ResourceTypes.Machines.Any(after.IsResourceType) && later.IsPublic && !earlier.IsPublic;
        if (isNewlyPublicMachine && !isMoreOpen)
        {
            AddChange($"{after.ID}|publicAddress", true, Severity.Medium, ChangeTopic.NetworkRule,
                $"{after.Name} now has a public address",
                $"Was: {earlier.AllowedFrom}. Now: {later.AllowedFrom}.", after.ID);
            return true;
        }
        if (!isMoreOpen || after.GetSetting(SettingNames.ResourceType) == null || !IsNetworked(after))
        {
            return false;
        }
        // Opening a second port is another change, so what is open belongs in the key.
        string openTo = $"{later.AllowedFrom}|{string.Join(',', later.OpenManagementPorts)}";
        AddChange($"{after.ID}|exposure|{openTo}", true, Severity.High, ChangeTopic.NetworkRule,
            $"{after.Name} can now be reached from anywhere",
            $"Was: {earlier.AllowedFrom}. Now: {later.AllowedFrom}.", after.ID);
        return true;
    }

    private static bool IsNetworked(CloudNode resource)
    {
        return TenantGraph.IsSensitive(resource) || ResourceTypes.Machines.Any(resource.IsResourceType);
    }

    private void AddSettingChange(
        CloudNode before,
        CloudNode after,
        string settingName,
        string? oldValue,
        string? newValue
    )
    {
        string key = $"{after.ID}|{settingName}|{newValue}";
        string fromTo = $"Was {oldValue ?? "not set"}, now {newValue ?? "not set"}.";
        switch (after.Type)
        {
            case NodeTypes.SentinelRule when settingName == SettingNames.Enabled:
                bool isDisabled = after.IsSettingFalse(SettingNames.Enabled);
                AddChange(key, true, isDisabled ? Severity.High : Severity.Low, ChangeTopic.SentinelRule,
                    $"The Sentinel rule “{after.Name}” was {(isDisabled ? "disabled" : "enabled")}",
                    $"In {_current.GetName(after.ParentID)}", after.ID);
                break;
            case NodeTypes.SentinelRule:
                // The whole query is too long to show, so say that it changed and where to look.
                AddChange(key, true, Severity.Medium, ChangeTopic.SentinelRule,
                    $"The {settingName} of the Sentinel rule “{after.Name}” was edited",
                    settingName == SettingNames.Query ? "Compare the old and new query in Sentinel." : fromTo, after.ID);
                break;
            case NodeTypes.DiagnosticSetting:
                AddChange(key, true, Severity.High, ChangeTopic.Logging,
                    $"{_current.GetName(after.ParentID)} sends its logs somewhere else", fromTo, after.ID);
                break;
            case NodeTypes.DefenderPlan:
                bool isOff = string.Equals(newValue, "Free", StringComparison.OrdinalIgnoreCase);
                AddChange(key, true, isOff ? Severity.High : Severity.Low, ChangeTopic.Defender,
                    $"Defender for {after.Name} was turned {(isOff ? "off" : "on")} in {_current.GetName(after.ParentID)}",
                    fromTo, after.ID);
                break;
            case NodeTypes.PolicyAssignment:
            case NodeTypes.PolicyExemption:
            case NodeTypes.ResourceLock:
                AddChange(key, true, Severity.Medium, ChangeTopic.Policy,
                    $"“{after.Name}” on {_current.GetName(after.ParentID)} was changed", $"{settingName}: {fromTo}", after.ID);
                break;
            case NodeTypes.SentinelAutomation:
                // Closing incidents by itself is how an alert disappears without anyone reading it.
                bool canHideAlerts =
                    after.IsSettingTrue(SettingNames.ClosesIncidents) && !after.IsSettingFalse(SettingNames.Enabled);
                AddChange(key, true, canHideAlerts ? Severity.High : Severity.Low, ChangeTopic.SentinelRule,
                    canHideAlerts
                        ? $"The automation “{after.Name}” now closes incidents by itself"
                        : $"The Sentinel automation “{after.Name}” was changed",
                    $"{settingName}: {fromTo}", after.ID);
                break;
            case NodeTypes.UnknownPrincipal
                when settingName == SettingNames.State
                    && newValue == EntraCollector.DeletedState
                    && before.Type is (NodeTypes.User or NodeTypes.App or NodeTypes.Group):
                // Its roles stay, so without this line nothing would show that it is gone.
                AddChange($"{key}|{before.Type}", true, Severity.Low, ChangeTopic.EntraRole, $"{before.Name} was deleted",
                    "The access it was given is still there, and works again if someone restores it.", after.ID);
                break;
            case NodeTypes.User or NodeTypes.App or NodeTypes.Group
                when settingName == SettingNames.State
                    && oldValue == EntraCollector.DeletedState
                    && IsRestored(after):
                AddRestored(after);
                break;
            case NodeTypes.App when settingName == SettingNames.Enabled && oldValue != null && newValue != null:
                bool isBack = after.IsSettingTrue(SettingNames.Enabled);
                AddChange(key, true, isBack ? Severity.High : Severity.Low, ChangeTopic.AppCredential,
                    $"The app {after.Name} was {(isBack ? "enabled again" : "disabled")}",
                    isBack ? "Its credentials and access work again." : "Nobody can sign in as it now.", after.ID);
                break;
            // An account that was deleted or couldn’t be looked up has neither value.
            case NodeTypes.User when settingName == SettingNames.Enabled
                && oldValue != null
                && (after.IsSettingFalse(SettingNames.Enabled) || (oldValue == "false" && newValue == "true")):
                bool canSignInAgain = after.IsSettingTrue(SettingNames.Enabled);
                AddChange(key, true, canSignInAgain ? Severity.High : Severity.Low, ChangeTopic.EntraRole,
                    $"The account {after.Name} was {(canSignInAgain ? "enabled again" : "disabled")}",
                    canSignInAgain ? "The access it still has works again." : "Nobody can sign in with it now.", after.ID);
                break;
            case NodeTypes.Credential when settingName is (SettingNames.Subject or SettingNames.Issuer):
                string trustingID = GetCredentialHolder(after);
                AddChange(key, true, Severity.High, ChangeTopic.AppCredential,
                    $"{_current.GetName(trustingID)} now trusts another {settingName} to sign in as it",
                    $"Federated credential “{after.Name}”. {fromTo}", trustingID);
                break;
            case NodeTypes.Credential when settingName == SettingNames.Certificate && oldValue != null && newValue != null:
                string replacedID = GetCredentialHolder(after);
                AddChange(key, true, Severity.High, ChangeTopic.AppCredential,
                    $"A certificate of {_current.GetName(replacedID)} was replaced by another one",
                    $"“{after.Name}” kept its ID, but its content is different.", replacedID);
                break;
            case NodeTypes.ConditionalAccess:
                AddChange(key, true, newValue == "enabled" ? Severity.Low : Severity.High, ChangeTopic.EntraRole,
                    $"The Conditional Access policy “{after.Name}” is now {newValue}", fromTo, after.ID);
                break;
            case NodeTypes.Resource when settingName is not (SettingNames.Location or SettingNames.Kind or SettingNames.SentinelEnabled):
                AddChange(key, true, IsWeakerSetting(settingName, newValue) ? Severity.High : Severity.Low,
                    ChangeTopic.Resource, $"{settingName} changed on {before.Name}", fromTo, after.ID);
                break;
        }
    }

    private void AddRestored(CloudNode principal)
    {
        // Enabling it later is another change, so that belongs in the key.
        bool isStillDisabled = principal.IsSettingFalse(SettingNames.Enabled);
        string state = isStillDisabled ? "disabled" : "enabled";
        AddChange($"{principal.ID}|{SettingNames.State}|{state}|{principal.Type}", true,
            isStillDisabled ? Severity.Low : Severity.High,
            ChangeTopic.EntraRole,
            $"{principal.Name} was restored after it had been deleted"
                + (principal.IsSettingTrue(SettingNames.Enabled) ? ", and is enabled" : ""),
            isStillDisabled
                ? "It is still disabled. The access it left behind works again once someone enables it."
                : "The access it left behind works again.",
            principal.ID);
    }

    /// An account or app without this setting only looks different because it couldn't be read.
    private static bool IsRestored(CloudNode principal)
    {
        return principal.Type == NodeTypes.Group
            ? EntraCollector.IsResolved(principal)
            : principal.GetSetting(SettingNames.Enabled) != null;
    }

    private string GetCredentialHolder(CloudNode credential)
    {
        return _current.GetOutgoing(credential.ID, EdgeKinds.Credential).FirstOrDefault()?.To ?? credential.ID;
    }

    private void AddPolicyRuleChange(CloudNode policy, string key, List<string> added, List<string> removed)
    {
        bool hasNewExclusion = added.Any(rule => rule.Contains(".exclude", StringComparison.OrdinalIgnoreCase));
        // Only a policy that covers more people or apps, or excludes fewer, is surely not weaker.
        bool isStricter =
            added.All(rule => rule.StartsWith("users.include") || rule.StartsWith("applications.include"))
            && removed.All(rule => rule.Contains(".exclude", StringComparison.OrdinalIgnoreCase));
        string title = hasNewExclusion
            ? $"The Conditional Access policy “{policy.Name}” has a new exclusion"
            : $"The Conditional Access policy “{policy.Name}” was edited";
        AddChange(key, true, isStricter ? Severity.Low : Severity.High, ChangeTopic.EntraRole, title,
            DescribeLists(added.Select(DescribePolicyRule).ToList(), removed.Select(DescribePolicyRule).ToList()),
            policy.ID);
    }

    private string DescribePolicyRule(string rule)
    {
        string[] nameAndValue = rule.Split('=', 2);
        CloudNode? principal = nameAndValue.Length < 2 ? null : _current.Find(CloudIDs.ForEntra(nameAndValue[1]));
        return principal == null ? rule : $"{nameAndValue[0]}={principal.Name}";
    }

    private void AddListChange(CloudNode node, string listName, List<string> added, List<string> removed)
    {
        string key = $"{node.ID}|{listName}|+{string.Join(',', added)}|-{string.Join(',', removed)}";
        switch (listName)
        {
            case SettingNames.PolicyRules:
                AddPolicyRuleChange(node, key, added, removed);
                break;
            case SettingNames.AllowedIPRanges:
                AddChange(key, true, added.Count > 0 ? Severity.High : Severity.Low, ChangeTopic.NetworkRule,
                    $"The firewall of {node.Name} was changed", DescribeLists(added, removed), node.ID);
                break;
            case SettingNames.InboundRules:
                bool opensUp = added.Select(InboundRule.FromText).Any(rule => rule?.IsAllow == true && rule.IsFromAnywhere);
                AddChange(key, true, opensUp ? Severity.High : Severity.Medium, ChangeTopic.NetworkRule,
                    $"The network rules in {node.Name} were changed",
                    DescribeLists(added.Select(DescribeRule).ToList(), removed.Select(DescribeRule).ToList()), node.ID);
                break;
            case SettingNames.Categories:
                AddChange(key, true, removed.Count > 0 ? Severity.High : Severity.Low, ChangeTopic.Logging,
                    $"{_current.GetName(node.ParentID)} changed which logs it sends", DescribeLists(added, removed), node.ID);
                break;
            case SettingNames.SubnetsWithoutRules when added.Count > 0:
                AddChange(key, true, Severity.Medium, ChangeTopic.NetworkRule,
                    $"{node.Name} has a new subnet with no network rules", string.Join(", ", added), node.ID);
                break;
        }
    }

    private static string DescribeRule(string ruleText)
    {
        InboundRule? rule = InboundRule.FromText(ruleText);
        return rule == null
            ? ruleText
            : $"{rule.Name} ({(rule.IsAllow ? "allow" : "deny")} port {string.Join("/", rule.Ports)} from {string.Join("/", rule.Sources)})";
    }

    private static string DescribeLists(List<string> added, List<string> removed)
    {
        List<string> parts = [];
        if (added.Count > 0)
        {
            parts.Add($"Added: {string.Join(", ", added)}.");
        }
        if (removed.Count > 0)
        {
            parts.Add($"Removed: {string.Join(", ", removed)}.");
        }
        return string.Join(" ", parts);
    }

    private static bool IsWeakerSetting(string settingName, string? newValue)
    {
        bool isNowTrue = string.Equals(newValue, "true", StringComparison.OrdinalIgnoreCase);
        switch (settingName)
        {
            case SettingNames.AnonymousAccess:
            case SettingNames.SharedKeyAccess:
            case SettingNames.AdminUser:
            case SettingNames.TemplateDeployment:
                return isNowTrue;
            case SettingNames.PurgeProtection:
            case SettingNames.RbacAuthorization:
            case SettingNames.LocalAuthDisabled:
            case SettingNames.EntraOnlySignIn:
            case SettingNames.EntraSignIn:
            case SettingNames.PrivateCluster:
                return !isNowTrue;
            case SettingNames.PublicNetworkAccess:
                return !string.Equals(newValue, "Disabled", StringComparison.OrdinalIgnoreCase);
            case SettingNames.DefaultAction:
                return !string.Equals(newValue, "Deny", StringComparison.OrdinalIgnoreCase);
            default:
                return false;
        }
    }

    private void AddChange(
        string key,
        bool isAdded,
        Severity severity,
        ChangeTopic topic,
        string title,
        string detail,
        string nodeID
    )
    {
        // Losing access is worth knowing about, but nobody has to act on it right away.
        List<ChangeTopic> accessTopics =
        [
            ChangeTopic.AzureRole, ChangeTopic.EntraRole, ChangeTopic.GroupMember,
            ChangeTopic.AppPermission, ChangeTopic.DataAccess, ChangeTopic.AppCredential,
        ];
        bool isConditionalAccess = nodeID.StartsWith("conditional-access:", StringComparison.Ordinal);
        bool isLostAccess = !isAdded && accessTopics.Contains(topic) && !isConditionalAccess;
        _changes.Add(
            new TenantChange(
                (isAdded ? "+" : "-") + key,
                isLostAccess ? Severity.Low : severity,
                topic,
                title,
                detail,
                nodeID,
                _comparedPlace
            )
        );
    }

    private static ScanPlace FindPlace(CloudEdge edge, TenantGraph graph)
    {
        string area = GetArea(edge, graph);
        switch (area)
        {
            case ScanAreas.AzureRoles:
            case ScanAreas.EligibleRoles:
                return new ScanPlace(area, GetSubscriptionNodeID(edge.To) ?? edge.To);
            case ScanAreas.Principals:
            case ScanAreas.Apps when edge.Kind == EdgeKinds.Owner:
                return new ScanPlace(area, edge.To);
            default:
                return new ScanPlace(area, null);
        }
    }

    private static ScanPlace FindPlace(CloudNode node)
    {
        string area = GetArea(node);
        switch (area)
        {
            case ScanAreas.Logging:
            case ScanAreas.Defender:
            case ScanAreas.Sentinel:
            case ScanAreas.Resources when node.Type == NodeTypes.Credential:
                return new ScanPlace(area, node.ParentID);
            case ScanAreas.Policies:
                // Locks are read per subscription, and all policies come from one list.
                bool isLock = node.Type == NodeTypes.ResourceLock;
                return new ScanPlace(area, isLock ? GetSubscriptionNodeID(node.ID) : node.ID);
            case ScanAreas.Principals:
            case ScanAreas.Apps when node.Type == NodeTypes.App:
                return new ScanPlace(area, node.ID);
            default:
                return new ScanPlace(area, null);
        }
    }

    private static string? GetSubscriptionNodeID(string azureID)
    {
        string? subscriptionID = CloudIDs.GetSubscriptionID(azureID);
        return subscriptionID == null ? null : CloudIDs.ForSubscription(subscriptionID);
    }

    private static string GetArea(CloudEdge edge, TenantGraph graph)
    {
        switch (edge.Kind)
        {
            case EdgeKinds.Role:
                return edge.State == CloudEdge.EligibleState ? ScanAreas.EligibleRoles : ScanAreas.AzureRoles;
            case EdgeKinds.DirectoryRole:
                return edge.State == CloudEdge.EligibleState
                    ? ScanAreas.EligibleDirectoryRoles
                    : ScanAreas.DirectoryRoles;
            case EdgeKinds.GraphPermission:
            case EdgeKinds.Credential:
                return ScanAreas.Apps;
            case EdgeKinds.Member:
                return ScanAreas.Principals;
            case EdgeKinds.Owner:
                return graph.Find(edge.To)?.Type == NodeTypes.Group ? ScanAreas.Principals : ScanAreas.Apps;
            default:
                return ScanAreas.Resources;
        }
    }

    private static string GetArea(CloudNode node)
    {
        switch (node.Type)
        {
            case NodeTypes.App:
                return ScanAreas.Apps;
            case NodeTypes.User:
            case NodeTypes.Group:
            case NodeTypes.UnknownPrincipal:
                return ScanAreas.Principals;
            case NodeTypes.RoleDefinition:
                return ScanAreas.AzureRoles;
            case NodeTypes.DirectoryRole:
                return ScanAreas.DirectoryRoles;
            case NodeTypes.Credential:
                // Credentials of managed identities hang under an Azure resource, and are read there.
                return node.ParentID == null ? ScanAreas.Apps : ScanAreas.Resources;
            case NodeTypes.SentinelRule:
            case NodeTypes.SentinelAutomation:
                return ScanAreas.Sentinel;
            case NodeTypes.DiagnosticSetting:
                return node.ParentID == CloudIDs.RootScope ? ScanAreas.EntraLogging : ScanAreas.Logging;
            case NodeTypes.DefenderPlan:
                return ScanAreas.Defender;
            case NodeTypes.PolicyAssignment:
            case NodeTypes.PolicyExemption:
            case NodeTypes.ResourceLock:
                return ScanAreas.Policies;
            case NodeTypes.ConditionalAccess:
                return ScanAreas.ConditionalAccess;
            default:
                return ScanAreas.Resources;
        }
    }
}
