using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

public class AccessMapBuilder
{
    private const int MaxSteps = 9;
    private const int MaxPerBox = 6;
    private const int MaxFromStart = 20;
    private const int MaxBoxes = 40;

    // Boxes that stand for many admins at once. They get their own question instead of filling every map.
    private static readonly List<string> TenantWideKeys = 
    [
        CloudIDs.EveryApp, AccessWalker.OrdinaryGroups, AccessWalker.OrdinaryUsers,
    ];

    private static readonly List<string> AccessAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Apps,
        ScanAreas.Principals, ScanAreas.DirectoryRoles, ScanAreas.EligibleDirectoryRoles,
    ];

    private readonly TenantGraph _graph;
    private readonly AccessWalker _walker;

    public AccessMapBuilder(TenantGraph graph)
    {
        _graph = graph;
        _walker = new AccessWalker(graph);
    }

    /// Who can get to this resource or scope?
    public AccessMap BuildRoutesTo(string targetID)
    {
        // The words describe everything found. Only the picture leaves things out.
        FullWalk direct = WalkEverything(targetID, isUpstream: true, staysOutOfTenantWide: true);
        List<string> directKeys = direct.Keys.Where(key => key != targetID).ToList();
        List<string> tenantAdminKeys = WalkEverything(targetID, isUpstream: true, staysOutOfTenantWide: false)
            .Keys.Except(directKeys)
            .Where(key => key != targetID)
            .ToList();
        int routeCount = direct
            .Links.Where(link =>
                link.ToKey == targetID
                && link.Level != AccessLevel.None
                && !TenantWideKeys.Contains(link.FromKey)
            )
            .DistinctBy(link => link.FromKey)
            .Count();
        string name = targetID == CloudIDs.EveryApp ? "the whole tenant" : _walker.Describe(targetID).Title;
        string summary =
            routeCount == 0
                ? $"Nothing we scanned leads to {name}, apart from view-only access."
                : $"{Count(routeCount, "way", "ways")} into {name}, used by {CountPrincipals(directKeys)}.";
        if (tenantAdminKeys.Any(key => _graph.Find(key) is { } node && NodeTypes.IsPrincipal(node.Type)))
        {
            summary += $" Admin roles over the whole tenant let in {CountPrincipals(tenantAdminKeys)} more.";
        }
        return MakeMap(Draw(targetID, isUpstream: true, direct), summary);
    }

    /// What can this person, app, resource or the internet get to?
    public AccessMap BuildReachOf(string sourceID)
    {
        FullWalk reach = WalkEverything(sourceID, isUpstream: false, staysOutOfTenantWide: false);
        int sensitiveCount = reach.Keys.Count(key => key != sourceID && IsSensitive(key));
        string name = sourceID == CloudIDs.Internet ? "The internet" : _walker.Describe(sourceID).Title;
        AccessMapDrawing drawing = Draw(sourceID, isUpstream: false, reach);
        string summary;
        if (reach.Keys.Contains(CloudIDs.EveryApp))
        {
            summary = $"{name} can take over the whole tenant.";
        }
        else if (drawing.Boxes.Count == 1)
        {
            summary = $"{name} can't reach anything we scanned.";
        }
        else
        {
            summary =
                sensitiveCount == 0
                    ? $"{name} reaches no data stores or vaults."
                    : $"{name} reaches {Count(sensitiveCount, "resource that holds", "resources that hold")} data or secrets.";
        }
        int webAppCount = sourceID == CloudIDs.Internet ? _walker.CountOpenWebApps() : 0;
        if (webAppCount > 0)
        {
            summary += $" That leaves out {Count(webAppCount, "web app that is open to everyone", "web apps that are open to everyone")}, as most are meant to be.";
        }
        int uncertainCount = sourceID == CloudIDs.Internet ? _walker.CountResourcesThatMayBeOpen() : 0;
        if (uncertainCount > 0)
        {
            summary += $" {Count(uncertainCount, "resource", "resources")} may also be open, because not all network rules were read.";
        }
        return MakeMap(drawing, summary);
    }

    public bool CanTakeOverTenant(string sourceID)
    {
        return WalkEverything(sourceID, isUpstream: false, staysOutOfTenantWide: false)
            .Keys.Contains(CloudIDs.EveryApp);
    }

    /// The fewest steps from the open internet to data, secrets or the tenant. Empty if none was found.
    public List<MapBox> FindShortestWayIn()
    {
        Dictionary<string, string> previousKey = [];
        HashSet<string> seen = [CloudIDs.Internet];
        Queue<string> keysToVisit = new([CloudIDs.Internet]);
        while (keysToVisit.TryDequeue(out string? key))
        {
            foreach (MapLink link in _walker.GetNext(key))
            {
                // An open network alone isn't a way in: the visitor still has to sign in.
                bool isDataOnly = !_walker.LeadsOn(link) && link.Level >= AccessLevel.ReadData;
                if (!isDataOnly && (!_walker.LeadsOn(link) || !seen.Add(link.ToKey)))
                {
                    continue;
                }
                bool isPrize =
                    link.ToKey == CloudIDs.EveryApp
                    || (link.Level >= AccessLevel.ReadData && IsSensitive(link.ToKey));
                if (isDataOnly && !isPrize)
                {
                    continue;
                }
                previousKey[link.ToKey] = key;
                if (isPrize)
                {
                    return TraceBack(link.ToKey, previousKey);
                }
                keysToVisit.Enqueue(link.ToKey);
            }
        }
        return [];
    }

    private List<MapBox> TraceBack(string lastKey, Dictionary<string, string> previousKey)
    {
        List<MapBox> path = [_walker.Describe(lastKey)];
        string key = lastKey;
        while (previousKey.TryGetValue(key, out string? earlierKey))
        {
            path.Add(_walker.Describe(earlierKey));
            key = earlierKey;
        }
        path.Reverse();
        return path;
    }

    private bool IsSensitive(string key)
    {
        return _graph.Find(key) is { } node && TenantGraph.IsSensitive(node);
    }

    private string CountPrincipals(List<string> keys)
    {
        List<CloudNode> nodes = keys.Select(_graph.Find).Where(node => node != null).Select(node => node!).ToList();
        int peopleCount = nodes.Count(node => node.Type == NodeTypes.User);
        int appCount = nodes.Count(node => node.Type is NodeTypes.App or NodeTypes.ManagedIdentity);
        int deletedCount = nodes.Count(node => node.Type == NodeTypes.UnknownPrincipal);
        string people = Count(peopleCount, "person", "people");
        string apps = Count(appCount, "app or identity", "apps and identities");
        return deletedCount == 0
            ? $"{people} and {apps}"
            : $"{people}, {apps} and {Count(deletedCount, "deleted identity", "deleted identities")}";
    }

    private FullWalk WalkEverything(string startKey, bool isUpstream, bool staysOutOfTenantWide)
    {
        FullWalk walk = new(startKey);
        // A box reached by weak access first may still be reached by stronger access later.
        HashSet<string> plannedKeys = [startKey];
        Queue<string> keysToVisit = new([startKey]);
        while (keysToVisit.TryDequeue(out string? key))
        {
            if (staysOutOfTenantWide && key != startKey && TenantWideKeys.Contains(key))
            {
                continue;
            }
            List<MapLink> links = isUpstream
                ? _walker.GetPrevious(key, key == startKey)
                : _walker.GetNext(key);
            foreach (MapLink link in links)
            {
                string otherKey = isUpstream ? link.FromKey : link.ToKey;
                walk.SeenKeys.Add(otherKey);
                // An open network is worth counting, but nobody gets further without signing in.
                if (link.Level == AccessLevel.None && link.FromKey != CloudIDs.Internet)
                {
                    continue;
                }
                walk.Links.Add(link);
                walk.Keys.Add(otherKey);
                bool leadsOn = isUpstream ? link.Level != AccessLevel.None : _walker.LeadsOn(link);
                if (leadsOn && plannedKeys.Add(otherKey))
                {
                    keysToVisit.Enqueue(otherKey);
                }
            }
        }
        return walk;
    }

    private AccessMapDrawing Draw(string startKey, bool isUpstream, FullWalk everything)
    {
        AccessMapDrawing drawing = new();
        drawing.Boxes[startKey] = _walker.Describe(startKey);
        HashSet<string> leadsToTenant = everything.FindKeysBefore(key => key == CloudIDs.EveryApp);
        HashSet<string> leadsToData = everything.FindKeysBefore(IsSensitive);
        int GetRank(string key)
        {
            // There isn't room for everything, so the routes that matter most are drawn first.
            if (isUpstream || leadsToTenant.Contains(key))
            {
                return 0;
            }
            return leadsToData.Contains(key) ? 1 : 2;
        }
        HashSet<string> visitedKeys = [];
        int visitNumber = 0;
        PriorityQueue<string, long> keysToVisit = new();
        void Plan(string key)
        {
            // Within a rank, first come first served.
            keysToVisit.Enqueue(key, GetRank(key) * (long)int.MaxValue + visitNumber++);
        }
        Plan(startKey);
        while (keysToVisit.TryDequeue(out string? key, out long _))
        {
            bool isStart = key == startKey;
            bool staysClosed = isUpstream && !isStart && TenantWideKeys.Contains(key);
            int depth = drawing.Boxes[key].Column;
            if (staysClosed || depth >= MaxSteps || !visitedKeys.Add(key))
            {
                continue;
            }
            List<MapLink> links = (isUpstream ? _walker.GetPrevious(key, isStart) : _walker.GetNext(key))
                .OrderBy(link => GetRank(isUpstream ? link.FromKey : link.ToKey))
                .ToList();
            int addedCount = 0;
            foreach (MapLink link in links)
            {
                string otherKey = isUpstream ? link.FromKey : link.ToKey;
                if (!drawing.Boxes.ContainsKey(otherKey))
                {
                    int mostFromHere = isStart ? MaxFromStart : MaxPerBox;
                    if (drawing.Boxes.Count >= MaxBoxes || addedCount >= mostFromHere)
                    {
                        continue;
                    }
                    MapBox box = _walker.Describe(otherKey);
                    box.Column = depth + 1;
                    drawing.Boxes[otherKey] = box;
                    addedCount++;
                }
                drawing.Links.Add(link);
                bool leadsOn = isUpstream ? link.Level != AccessLevel.None : _walker.LeadsOn(link);
                if (leadsOn && !visitedKeys.Contains(otherKey))
                {
                    Plan(otherKey);
                }
            }
        }
        drawing.HiddenCount = everything.SeenKeys.Count(key => !drawing.Boxes.ContainsKey(key));
        PlaceBoxes(drawing, startKey, isUpstream);
        return drawing;
    }

    /// Puts each box one column past the last box that leads to it, so every arrow points right.
    private static void PlaceBoxes(AccessMapDrawing walk, string startKey, bool isUpstream)
    {
        Dictionary<string, List<MapLink>> linksByStart = walk
            .Links.GroupBy(link => isUpstream ? link.ToKey : link.FromKey)
            .ToDictionary(group => group.Key, group => group.ToList());
        List<MapLink> forwardLinks = [];
        List<string> finishedKeys = [];
        HashSet<string> openKeys = [];
        void Visit(string key)
        {
            openKeys.Add(key);
            foreach (MapLink link in linksByStart.GetValueOrDefault(key) ?? [])
            {
                string otherKey = isUpstream ? link.FromKey : link.ToKey;
                // A link back to a box we came through would only draw a circle.
                if (openKeys.Contains(otherKey))
                {
                    continue;
                }
                forwardLinks.Add(link);
                if (!finishedKeys.Contains(otherKey))
                {
                    Visit(otherKey);
                }
            }
            openKeys.Remove(key);
            finishedKeys.Add(key);
        }
        Visit(startKey);
        walk.Links.Clear();
        walk.Links.AddRange(forwardLinks);

        Dictionary<string, string> parentByKey = [];
        walk.Boxes[startKey].Column = 0;
        ILookup<string, MapLink> forwardByStart = forwardLinks.ToLookup(link =>
            isUpstream ? link.ToKey : link.FromKey
        );
        // Reversed finishing order visits a box only after everything that leads to it.
        foreach (string key in finishedKeys.AsEnumerable().Reverse())
        {
            foreach (MapLink link in forwardByStart[key])
            {
                string otherKey = isUpstream ? link.FromKey : link.ToKey;
                int column = walk.Boxes[key].Column + 1;
                if (!parentByKey.ContainsKey(otherKey) || column > walk.Boxes[otherKey].Column)
                {
                    walk.Boxes[otherKey].Column = column;
                    parentByKey[otherKey] = key;
                }
            }
        }
        PlaceRows(walk, startKey, parentByKey);
        if (isUpstream)
        {
            int lastColumn = walk.Boxes.Values.Max(box => box.Column);
            foreach (MapBox box in walk.Boxes.Values)
            {
                box.Column = lastColumn - box.Column;
            }
        }
    }

    /// Every end of a branch gets its own row, and each box sits level with its first child.
    private static void PlaceRows(AccessMapDrawing walk, string startKey, Dictionary<string, string> parentByKey)
    {
        ILookup<string, string> childrenByKey = walk
            .Boxes.Keys.Where(parentByKey.ContainsKey)
            .ToLookup(key => parentByKey[key]);
        int nextRow = 0;
        void Place(string key)
        {
            List<string> children = childrenByKey[key].ToList();
            children.ForEach(Place);
            walk.Boxes[key].Row = children.Count == 0 ? nextRow++ : walk.Boxes[children[0]].Row;
        }
        Place(startKey);
    }

    private AccessMap MakeMap(AccessMapDrawing drawing, string summary)
    {
        bool isScanComplete = AccessAreas.All(area =>
            new ScanPlace(area, null).WasReadBy(_graph.Snapshot)
        );
        if (!isScanComplete)
        {
            summary += " Some access couldn’t be read, so there may be more. See Scan coverage.";
        }
        List<MapLink> links = drawing
            .Links.DistinctBy(link => (link.FromKey + ">" + link.ToKey))
            .ToList();
        return new AccessMap(summary, drawing.Boxes.Values.ToList(), links, drawing.HiddenCount);
    }

    private static string Count(int amount, string singular, string plural)
    {
        return $"{amount} {(amount == 1 ? singular : plural)}";
    }

    /// Everything that can be reached, without a limit. Too much to draw, but right to count.
    private class FullWalk
    {
        public HashSet<string> Keys { get; }

        // Also what can only be looked at.
        public HashSet<string> SeenKeys { get; }
        public List<MapLink> Links { get; } = [];

        public FullWalk(string startKey)
        {
            Keys = [startKey];
            SeenKeys = [startKey];
        }

        public HashSet<string> FindKeysBefore(Func<string, bool> isDestination)
        {
            ILookup<string, string> previousKeys = Links.ToLookup(link => link.ToKey, link => link.FromKey);
            HashSet<string> found = Keys.Where(isDestination).ToHashSet();
            Queue<string> keysToVisit = new(found);
            while (keysToVisit.TryDequeue(out string? key))
            {
                foreach (string previousKey in previousKeys[key].Where(found.Add))
                {
                    keysToVisit.Enqueue(previousKey);
                }
            }
            return found;
        }
    }

    private class AccessMapDrawing
    {
        public Dictionary<string, MapBox> Boxes { get; } = [];
        public List<MapLink> Links { get; } = [];
        public int HiddenCount { get; set; }
    }
}
