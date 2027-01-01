using System.Collections.Concurrent;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

public enum SignalState
{
    Yes,
    No,
    NotUsed,
    CantTell,
}

public class SignalRow
{
    public string Signal { get; }

    // One state per subscription, in the order of BlindSpotReport.Subscriptions.
    public List<SignalState> States { get; }

    public SignalRow(string signal, List<SignalState> states)
    {
        Signal = signal;
        States = states;
    }
}

public class BlindSpot
{
    public Severity Severity { get; }
    public string Title { get; }
    public string Detail { get; }

    public BlindSpot(Severity severity, string title, string detail)
    {
        Severity = severity;
        Title = title;
        Detail = detail;
    }
}

public class BlindSpotReport
{
    public bool HasSentinel { get; }
    public List<CloudNode> Subscriptions { get; }
    public List<SignalRow> Signals { get; }
    public List<BlindSpot> Quietened { get; }
    public List<BlindSpot> Unwatched { get; }

    // What the scan couldn't read. There can be blind spots in there that nothing here counts.
    public List<string> UnreadAreas { get; }

    public BlindSpotReport(
        bool hasSentinel,
        List<CloudNode> subscriptions,
        List<SignalRow> signals,
        List<BlindSpot> quietened,
        List<BlindSpot> unwatched,
        List<string> unreadAreas
    )
    {
        HasSentinel = hasSentinel;
        Subscriptions = subscriptions;
        Signals = signals;
        Quietened = quietened;
        Unwatched = unwatched;
        UnreadAreas = unreadAreas;
    }

    /// Known blind spots only. With unread areas this is the least there can be.
    public int Count
    {
        get
        {
            int missingSignals = Signals.Sum(row =>
                row.States.Count(state => state == SignalState.No)
            );
            return missingSignals + Quietened.Count + Unwatched.Count;
        }
    }

    /// For places without room to explain, so that a count that may be too low never looks final.
    public string GetShortCount()
    {
        if (UnreadAreas.Count == 0)
        {
            return Count.ToString();
        }
        return Count == 0 ? "?" : $"{Count}+";
    }
}

public class SentinelVerdict
{
    // Never a plain "yes": a rule can read a table and still not match.
    public const string No = "No";
    public const string Probably = "Probably";
    // No rule seems to look for it, but a query can be written in a way we don't recognise.
    public const string ProbablyNot = "Probably not";
    public const string CantTell = "Can’t tell";

    public string Answer { get; }
    public string Reason { get; }

    public SentinelVerdict(string answer, string reason)
    {
        Answer = answer;
        Reason = reason;
    }
}

public class BlindSpotAnalyzer
{
    private const string ServerPlan = "VirtualMachines";
    private static readonly TimeSpan LongestSilence = TimeSpan.FromDays(2);
    private static readonly List<string> AreasThatMatter =
    [
        ScanAreas.Resources, ScanAreas.Logging, ScanAreas.EntraLogging, ScanAreas.Defender,
        ScanAreas.Sentinel, ScanAreas.LogTables,
    ];

    /// Microsoft writes to these all the time once they are connected. So when a rule reads one that
    /// isn't among the tables with recent rows, it stopped long ago or was never connected.
    public static readonly List<string> SteadyTables =
    [
        LoggedEvent.ActivityTable, LoggedEvent.EntraAuditTable, "SigninLogs",
    ];

    // The categories that say who read or changed data. Others, such as policy checks or scheduler
    // messages, can be on while nobody records access.
    private static readonly Dictionary<string, List<string>> AccessLogCategories = new()
    {
        [ResourceTypes.KeyVault] = ["AuditEvent", "audit", "allLogs"],
        [ResourceTypes.Kubernetes] = ["kube-audit", "kube-audit-admin", "audit", "allLogs"],
        [ResourceTypes.CosmosDB] =
        [
            "DataPlaneRequests", "MongoRequests", "CassandraRequests", "GremlinRequests",
            "TableApiRequests", "audit", "allLogs",
        ],
    };

    // New subscriptions can't turn these on, but where they are on they still protect their own service.
    private static readonly Dictionary<string, string> OlderPlans = new()
    {
        [ResourceTypes.Kubernetes] = "KubernetesService",
        [ResourceTypes.ContainerRegistry] = "ContainerRegistry",
    };

    private readonly TenantGraph _graph;
    private readonly List<CloudNode> _sentinelWorkspaces;
    private readonly List<CloudNode> _enabledRules;
    private readonly bool _hasEveryResource;
    private readonly Lazy<ILookup<string, CloudNode>> _resourcesBySubscription;
    private readonly ConcurrentDictionary<string, List<CloudNode>> _rulesByOperations = [];

    public BlindSpotAnalyzer(TenantGraph graph)
    {
        _graph = graph;
        _hasEveryResource = WasRead(ScanAreas.Resources, null);
        _resourcesBySubscription = new Lazy<ILookup<string, CloudNode>>(GroupResourcesBySubscription);
        _sentinelWorkspaces = graph
            .GetResources(ResourceTypes.LogWorkspace)
            .Where(workspace => workspace.IsSettingTrue(SettingNames.SentinelEnabled))
            .ToList();
        _enabledRules = graph
            .GetNodes(NodeTypes.SentinelRule)
            .Where(rule => rule.IsSettingTrue(SettingNames.Enabled))
            .ToList();
    }

    public static string KeepWatchedWords(string query)
    {
        return LoggedEvent.KeepWatchedWords(query);
    }

    /// Whether a service records who reads or changes its data, wherever that log goes.
    public static bool LogsAccess(TenantGraph graph, CloudNode resource)
    {
        List<string> accessCategories = AccessLogCategories.GetValueOrDefault(
            resource.GetSetting(SettingNames.ResourceType) ?? "",
            []
        );
        return graph
            .GetChildren(resource.ID, NodeTypes.DiagnosticSetting)
            .SelectMany(setting => setting.GetList(SettingNames.Categories))
            .Any(category => accessCategories.Contains(category, StringComparer.OrdinalIgnoreCase));
    }

    public BlindSpotReport Analyze()
    {
        List<CloudNode> subscriptions = _graph
            .GetNodes(NodeTypes.Subscription)
            .OrderBy(subscription => subscription.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        List<SignalRow> signals =
        [
            new("Activity log reaches Sentinel", subscriptions.Select(GetActivityLogState).ToList()),
            MakeLogRow("Key Vault access is logged", subscriptions, ResourceTypes.KeyVault),
            MakeLogRow("Kubernetes activity is logged", subscriptions, ResourceTypes.Kubernetes),
            MakeLogRow("Cosmos DB access is logged", subscriptions, ResourceTypes.CosmosDB),
            new("Defender plans are on", subscriptions.Select(GetDefenderState).ToList()),
        ];
        return new BlindSpotReport(
            _sentinelWorkspaces.Count > 0,
            subscriptions,
            signals.Where(row => row.States.Any(state => state != SignalState.NotUsed)).ToList(),
            FindQuietened(),
            FindUnwatched(),
            AreasThatMatter.Where(area => !WasRead(area, null)).ToList()
        );
    }

    public SentinelVerdict WouldSentinelSee(TenantChange change)
    {
        if (_sentinelWorkspaces.Count == 0)
        {
            return _hasEveryResource
                ? new SentinelVerdict(SentinelVerdict.No, "No workspace with Sentinel was found.")
                : new SentinelVerdict(SentinelVerdict.CantTell, "Not every resource could be read.");
        }
        LoggedEvent? loggedEvent = LoggedEvent.Find(change, _graph);
        if (loggedEvent == null)
        {
            return new SentinelVerdict(
                SentinelVerdict.CantTell,
                "We don’t know how Azure logs this kind of change."
            );
        }
        if (!WasRead(ScanAreas.Sentinel, null))
        {
            return CantTellWithoutSettings();
        }
        string loggedNodeID = CloudIDs.RootScope;
        string neededCategory = "AuditLogs";
        string missingLog = "Entra audit logs are not sent to Sentinel.";
        if (loggedEvent.Table == LoggedEvent.ActivityTable)
        {
            string? subscriptionID = CloudIDs.GetSubscriptionID(change.NodeID);
            if (subscriptionID == null)
            {
                return new SentinelVerdict(
                    SentinelVerdict.CantTell,
                    "It happened above the subscriptions. A management group can send its own activity log, and this scan doesn’t read where."
                );
            }
            loggedNodeID = CloudIDs.ForSubscription(subscriptionID);
            neededCategory = "Administrative";
            missingLog = $"{_graph.GetName(loggedNodeID)} does not send its activity log to Sentinel.";
        }
        bool wereSettingsRead =
            loggedEvent.Table == LoggedEvent.ActivityTable
                ? WasRead(ScanAreas.Logging, loggedNodeID)
                : WasRead(ScanAreas.EntraLogging, null);
        if (!wereSettingsRead)
        {
            return CantTellWithoutSettings();
        }
        List<CloudNode> receivingWorkspaces = FindReceivingWorkspaces(loggedNodeID, neededCategory);
        List<CloudNode> workspacesWithRows = receivingWorkspaces
            .Where(workspace => !IsTableSilent(workspace.ID, loggedEvent.Table))
            .ToList();
        if (workspacesWithRows.Count == 0 && CanGoToUnknownWorkspace(loggedNodeID, neededCategory))
        {
            return new SentinelVerdict(
                SentinelVerdict.CantTell,
                "The log goes to a workspace this scan could not read, which may have Sentinel."
            );
        }
        if (workspacesWithRows.Count == 0)
        {
            return new SentinelVerdict(
                SentinelVerdict.No,
                receivingWorkspaces.Count == 0
                    ? missingLog
                    : $"The log is set up, but nothing has arrived in {loggedEvent.Table} for two days."
            );
        }
        return JudgeRules(loggedEvent, workspacesWithRows);
    }

    private SentinelVerdict JudgeRules(LoggedEvent loggedEvent, List<CloudNode> receivingWorkspaces)
    {
        List<CloudNode> watchingRules = FindWatchingRules(loggedEvent);
        CloudNode? matchingRule = watchingRules.Find(rule =>
            receivingWorkspaces.Any(workspace => workspace.ID == rule.ParentID)
        );
        string arrival = receivingWorkspaces.Any(workspace => WasRead(ScanAreas.LogTables, workspace.ID))
            ? "The log arrives"
            : "The log is set up, though this scan could not check that it arrives";
        if (matchingRule != null)
        {
            return new SentinelVerdict(
                SentinelVerdict.Probably,
                $"{arrival}, and the rule “{matchingRule.Name}” reads it."
            );
        }
        CloudNode? ruleAcrossWorkspaces = watchingRules.Find(LoggedEvent.ReadsOtherWorkspaces);
        if (ruleAcrossWorkspaces != null)
        {
            return new SentinelVerdict(
                SentinelVerdict.CantTell,
                $"The rule “{ruleAcrossWorkspaces.Name}” looks for this across workspaces. Check that it reads {receivingWorkspaces[0].Name}."
            );
        }
        return watchingRules.Count > 0
            ? new SentinelVerdict(
                SentinelVerdict.ProbablyNot,
                $"The rule “{watchingRules[0].Name}” looks for this in {_graph.GetName(watchingRules[0].ParentID)}, but this log goes to {receivingWorkspaces[0].Name}."
            )
            : new SentinelVerdict(
                SentinelVerdict.ProbablyNot,
                $"{arrival}, but no enabled rule looks for {loggedEvent.Description}."
            );
    }

    /// Many changes are logged the same way, so each kind goes through the rules only once.
    private List<CloudNode> FindWatchingRules(LoggedEvent loggedEvent)
    {
        List<string> operationNames = loggedEvent.Operations.Select(operation => operation.FullName).ToList();
        return _rulesByOperations.GetOrAdd(
            $"{loggedEvent.Table}: {string.Join("; ", operationNames)}",
            _ => _enabledRules.Where(loggedEvent.IsWatchedBy).ToList()
        );
    }

    private ILookup<string, CloudNode> GroupResourcesBySubscription()
    {
        return _graph
            .GetNodes(NodeTypes.Resource)
            .ToLookup(resource =>
                _graph
                    .GetScopeChain(resource.ID)
                    .Find(scopeID => _graph.Find(scopeID)?.Type == NodeTypes.Subscription) ?? ""
            );
    }

    private List<CloudNode> GetResourcesIn(CloudNode subscription, string resourceType)
    {
        return _resourcesBySubscription
            .Value[subscription.ID]
            .Where(resource => resource.IsResourceType(resourceType))
            .ToList();
    }

    private bool WasRead(string area, string? itemID)
    {
        return new ScanPlace(area, itemID).WasReadBy(_graph.Snapshot);
    }

    private static SentinelVerdict CantTellWithoutSettings()
    {
        return new SentinelVerdict(
            SentinelVerdict.CantTell,
            "This scan could not read every logging setting or Sentinel rule."
        );
    }

    private SignalState GetActivityLogState(CloudNode subscription)
    {
        List<CloudNode> receivingWorkspaces = FindReceivingWorkspaces(subscription.ID, "Administrative");
        List<CloudNode> checkedWorkspaces = receivingWorkspaces
            .Where(workspace => WasRead(ScanAreas.LogTables, workspace.ID))
            .ToList();
        if (checkedWorkspaces.Any(workspace => !IsTableSilent(workspace.ID, LoggedEvent.ActivityTable)))
        {
            return SignalState.Yes;
        }
        bool isCertain =
            WasRead(ScanAreas.Logging, subscription.ID)
            && checkedWorkspaces.Count == receivingWorkspaces.Count
            && !CanGoToUnknownWorkspace(subscription.ID, "Administrative");
        return isCertain ? SignalState.No : SignalState.CantTell;
    }

    private SignalRow MakeLogRow(string signal, List<CloudNode> subscriptions, string resourceType)
    {
        List<SignalState> states = subscriptions
            .Select(subscription => GetAccessLogState(GetResourcesIn(subscription, resourceType)))
            .ToList();
        return new SignalRow(signal, states);
    }

    private SignalState GetAccessLogState(List<CloudNode> resources)
    {
        List<CloudNode> resourcesWithoutLog = resources
            .Where(resource => !LogsAccess(_graph, resource))
            .ToList();
        // One resource that surely has no log is enough for a No, whatever else wasn't read.
        if (resourcesWithoutLog.Any(resource => WasRead(ScanAreas.Logging, resource.ID)))
        {
            return SignalState.No;
        }
        if (resourcesWithoutLog.Count > 0 || !_hasEveryResource)
        {
            return SignalState.CantTell;
        }
        return resources.Count == 0 ? SignalState.NotUsed : SignalState.Yes;
    }

    private SignalState GetDefenderState(CloudNode subscription)
    {
        List<CloudNode> plans = _graph.GetChildren(subscription.ID, NodeTypes.DefenderPlan);
        List<string> plansThatAreOn = plans
            .Where(plan => plan.GetSetting(SettingNames.Tier) == "Standard")
            .Select(plan => plan.Name)
            .ToList();
        List<string> missingPlans = FindNeededPlans(subscription, plansThatAreOn)
            .Except(plansThatAreOn, StringComparer.OrdinalIgnoreCase)
            .ToList();
        bool wereAllPlansRead = WasRead(ScanAreas.Defender, subscription.ID);
        bool isOneSurelyOff = missingPlans.Any(missingPlan =>
            wereAllPlansRead
            || plans.Any(plan => plan.Name.Equals(missingPlan, StringComparison.OrdinalIgnoreCase))
        );
        if (isOneSurelyOff)
        {
            return SignalState.No;
        }
        // An unread resource can need a plan that is off.
        bool isCertain = missingPlans.Count == 0 && _hasEveryResource;
        return isCertain && !HasUnclearScaleSet(subscription, plansThatAreOn)
            ? SignalState.Yes
            : SignalState.CantTell;
    }

    /// The nodes of a cluster are a scale set too. The Containers plan covers those, and every other set
    /// needs the plan for servers. The snapshot doesn't say which set belongs to a cluster.
    private bool HasUnclearScaleSet(CloudNode subscription, List<string> plansThatAreOn)
    {
        return HasResource(subscription, ResourceTypes.ScaleSet)
            && HasResource(subscription, ResourceTypes.Kubernetes)
            && !plansThatAreOn.Contains(ServerPlan, StringComparer.OrdinalIgnoreCase);
    }

    private bool HasResource(CloudNode subscription, string resourceType)
    {
        return GetResourcesIn(subscription, resourceType).Count > 0;
    }

    private List<string> FindNeededPlans(CloudNode subscription, List<string> plansThatAreOn)
    {
        // Names from the pricings API.
        SortedDictionary<string, string> planByType = new()
        {
            [ResourceTypes.KeyVault] = "KeyVaults",
            [ResourceTypes.StorageAccount] = "StorageAccounts",
            [ResourceTypes.VirtualMachine] = ServerPlan,
            [ResourceTypes.SqlServer] = "SqlServers",
            [ResourceTypes.Kubernetes] = "Containers",
            [ResourceTypes.WebApp] = "AppServices",
            [ResourceTypes.CosmosDB] = "CosmosDbs",
            [ResourceTypes.PostgreSql] = "OpenSourceRelationalDatabases",
            [ResourceTypes.MySql] = "OpenSourceRelationalDatabases",
            [ResourceTypes.ContainerRegistry] = "Containers",
        };
        if (!HasResource(subscription, ResourceTypes.Kubernetes))
        {
            planByType[ResourceTypes.ScaleSet] = ServerPlan;
        }
        List<string> plans = planByType
            .Where(planForType => HasResource(subscription, planForType.Key))
            .Where(planForType =>
                !plansThatAreOn.Contains(
                    OlderPlans.GetValueOrDefault(planForType.Key, planForType.Value),
                    StringComparer.OrdinalIgnoreCase
                )
            )
            .Select(planForType => planForType.Value)
            .Distinct()
            .ToList();
        // This plan watches the management API itself, so every subscription needs it.
        plans.Add("Arm");
        return plans;
    }

    private List<CloudNode> FindReceivingWorkspaces(string loggedNodeID, string neededCategory)
    {
        List<string> workspaceIDs = FindLogDestinations(loggedNodeID, neededCategory);
        return _sentinelWorkspaces.Where(workspace => workspaceIDs.Contains(workspace.ID)).ToList();
    }

    /// Whether the log goes somewhere that we can't check for Sentinel.
    private bool CanGoToUnknownWorkspace(string loggedNodeID, string neededCategory)
    {
        return FindLogDestinations(loggedNodeID, neededCategory)
            .Where(workspaceID => _sentinelWorkspaces.All(workspace => workspace.ID != workspaceID))
            .Any(workspaceID => !_hasEveryResource || _graph.Find(workspaceID) == null);
    }

    private List<string> FindLogDestinations(string loggedNodeID, string neededCategory)
    {
        return _graph
            .GetChildren(loggedNodeID, NodeTypes.DiagnosticSetting)
            .Where(setting =>
                setting
                    .GetList(SettingNames.Categories)
                    .Any(category =>
                        category.Equals(neededCategory, StringComparison.OrdinalIgnoreCase)
                        || category.Equals("allLogs", StringComparison.OrdinalIgnoreCase)
                        || category.Equals("audit", StringComparison.OrdinalIgnoreCase)
                    )
            )
            .Select(setting => setting.GetSetting(SettingNames.WorkspaceID))
            .Where(workspaceID => workspaceID != null)
            .Select(workspaceID => workspaceID!)
            .ToList();
    }

    private bool IsTableSilent(string workspaceID, string tableName)
    {
        if (!WasRead(ScanAreas.LogTables, workspaceID))
        {
            return false;
        }
        return !_graph
            .GetChildren(workspaceID, NodeTypes.LogTable)
            .Any(table =>
                table.Name.Equals(tableName, StringComparison.OrdinalIgnoreCase)
                && table.GetDate(SettingNames.LastRow)
                    > _graph.Snapshot.ScannedAt.Subtract(LongestSilence)
            );
    }

    private List<BlindSpot> FindQuietened()
    {
        List<BlindSpot> quietened = _graph
            .GetNodes(NodeTypes.SentinelRule)
            .Where(rule => rule.IsSettingFalse(SettingNames.Enabled))
            .Select(rule => new BlindSpot(
                Severity.High,
                $"Rule disabled: {rule.Name}",
                $"In {_graph.GetName(rule.ParentID)}. It raises no alerts while it is off."
            ))
            .ToList();
        quietened.AddRange(
            _graph
                .GetNodes(NodeTypes.SentinelAutomation)
                .Where(automation =>
                    automation.IsSettingTrue(SettingNames.ClosesIncidents)
                    && !automation.IsSettingFalse(SettingNames.Enabled)
                )
                .Select(automation => new BlindSpot(
                    Severity.High,
                    $"Automation closes incidents by itself: {automation.Name}",
                    $"In {_graph.GetName(automation.ParentID)}. Matching incidents close before anyone sees them."
                ))
        );
        List<CloudNode> silentTables = _enabledRules
            .SelectMany(FindTablesReadBy)
            .DistinctBy(table => table.ID)
            .Where(table => IsTableSilent(table.ParentID!, table.Name))
            .ToList();
        quietened.AddRange(
            silentTables.Select(table => new BlindSpot(
                Severity.High,
                $"{table.Name} is silent",
                $"Enabled rules in {_graph.GetName(table.ParentID)} read this table, but no rows arrived in the last two days."
            ))
        );
        return quietened;
    }

    private List<CloudNode> FindTablesReadBy(CloudNode rule)
    {
        string workspaceID = rule.ParentID ?? "";
        List<CloudNode> tables = _graph.GetChildren(workspaceID, NodeTypes.LogTable).ToList();
        // A rule that reads other workspaces can mean the table over there.
        if (!LoggedEvent.ReadsOtherWorkspaces(rule))
        {
            tables.AddRange(
                SteadyTables
                    .Except(tables.Select(table => table.Name), StringComparer.OrdinalIgnoreCase)
                    .Select(tableName => new CloudNode(
                        $"{workspaceID}/table/{tableName.ToLowerInvariant()}",
                        NodeTypes.LogTable,
                        tableName,
                        workspaceID
                    ))
                    .ToList()
            );
        }
        List<string> tableNames = LoggedEvent.FindTables(
            rule.GetSetting(SettingNames.Query) ?? "",
            tables.Select(table => table.Name).ToList()
        );
        return tables.Where(table => tableNames.Contains(table.Name)).ToList();
    }

    private List<BlindSpot> FindUnwatched()
    {
        // With no Sentinel at all, one clear message beats a list of missing rules.
        if (_sentinelWorkspaces.Count == 0 || !_hasEveryResource || !WasRead(ScanAreas.Sentinel, null))
        {
            return [];
        }
        return LoggedEvent
            .WorthWatching.Where(loggedEvent => !_enabledRules.Any(loggedEvent.IsWatchedBy))
            .Select(loggedEvent => new BlindSpot(
                LoggedEvent.WorthWatching.IndexOf(loggedEvent) < LoggedEvent.MostImportantCount
                    ? Severity.Medium
                    : Severity.Low,
                $"No rule looks for {loggedEvent.Description}",
                $"No enabled rule reads {loggedEvent.Table} for this."
            ))
            .ToList();
    }
}
