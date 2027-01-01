using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;

namespace EZCloudMap.Monitoring;

/// Works out from a scan who can open EZCloudMap's own storage without going through EZCloudMap.
public class StorageAccessChecker
{
    private const string AppServiceType = "microsoft.web/sites";
    private const string ReadBlobs = "microsoft.storage/storageaccounts/blobservices/containers/blobs/read";
    private const string ChangeStorage = "microsoft.storage/storageaccounts/write";

    // Each of these hands out a key, or a link signed with one.
    private static readonly List<string> AccountKeyActions =
    [
        "microsoft.storage/storageaccounts/listkeys/action",
        "microsoft.storage/storageaccounts/regeneratekey/action",
        "microsoft.storage/storageaccounts/listaccountsas/action",
        "microsoft.storage/storageaccounts/listservicesas/action",
    ];
    private static readonly List<string> UseKeyActions =
    [
        "microsoft.keyvault/vaults/keys/unwrap/action", "microsoft.keyvault/vaults/keys/decrypt/action",
    ];
    private static readonly List<string> UseKeyPermissions = ["keys/unwrapkey", "keys/decrypt", "keys/all"];
    private static readonly List<string> NeededAreas =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Principals,
    ];

    private readonly HistoryContainerAddress _container;
    private readonly EncryptionKeyAddress _encryptionKey;
    private readonly IOwnIdentity _ownIdentity;

    public StorageAccessChecker(
        HistoryContainerAddress container,
        EncryptionKeyAddress encryptionKey,
        IOwnIdentity ownIdentity
    )
    {
        _container = container;
        _encryptionKey = encryptionKey;
        _ownIdentity = ownIdentity;
    }

    /// Keeps who was found earlier on the list for as long as this scan can't tell that they are gone.
    public async Task<StorageAccessReport> CheckAsync(
        Snapshot snapshot,
        StorageAccessReport? earlierReport,
        CancellationToken cancellationToken
    )
    {
        string? ownObjectID = await _ownIdentity.GetObjectIDAsync(cancellationToken);
        string? ownNodeID = ownObjectID == null ? null : CloudIDs.ForEntra(ownObjectID);
        TenantGraph graph = new(snapshot);
        CloudNode? storage = FindByName(graph, ResourceTypes.StorageAccount, _container.StorageAccount);
        CloudNode? vault = FindByName(graph, ResourceTypes.KeyVault, _encryptionKey.Vault);

        List<Grant> keyGrants = vault == null ? [] : FindKeyGrants(graph, vault, ownNodeID);
        HashSet<string> keyUserIDs = keyGrants.Select(grant => grant.PrincipalID).ToHashSet();
        List<Grant> readGrants = [];
        List<Grant> possibleGrants = [];
        if (storage != null)
        {
            AddStorageGrants(graph, storage, ownNodeID, readGrants, possibleGrants);
        }
        readGrants.AddRange(FindOthersRunningAsSelf(graph, ownNodeID));
        HashSet<string> readerIDs = readGrants.Select(grant => grant.PrincipalID).ToHashSet();
        bool isKeyUseInSight =
            vault != null
            && snapshot.IsAreaComplete(ScanAreas.Resources)
            && snapshot.IsAreaComplete(ScanAreas.AzureRoles)
            && snapshot.IsAreaComplete(ScanAreas.Principals);
        List<StorageAccessHolder> earlierReaders = earlierReport?.Readers ?? [];
        bool? CanUseKey(Grant grant, string holderKey)
        {
            if (keyUserIDs.Contains(grant.PrincipalID) || grant.Assignment.Kind == EdgeKinds.RunsAs)
            {
                return true;
            }
            bool couldEarlier = earlierReaders.Any(reader => reader.Key == holderKey && reader.CanUseKey == true);
            return isKeyUseInSight ? false : couldEarlier ? true : null;
        }
        List<StorageAccessHolder> readers = ToHolders(graph, readGrants, CanUseKey);
        readers.AddRange(
            earlierReaders.Where(earlierReader =>
                !readers.Any(reader => reader.Key == earlierReader.Key)
                && !IsInSight(earlierReader, snapshot, storage)
            ).ToList()
        );
        List<Grant> onlyPossibleGrants = possibleGrants
            .Where(grant => !readerIDs.Contains(grant.PrincipalID))
            .ToList();
        return new StorageAccessReport(
            DescribeProblem(snapshot, storage, vault),
            readers,
            ToHolders(graph, onlyPossibleGrants, CanUseKey),
            ToHolders(graph, keyGrants, CanUseKey)
        );
    }

    /// Whatever runs as EZCloudMap's identity can read everything as EZCloudMap, and no role shows it.
    private List<Grant> FindOthersRunningAsSelf(TenantGraph graph, string? ownNodeID)
    {
        if (ownNodeID == null)
        {
            return [];
        }
        return graph
            .GetIncoming(ownNodeID, EdgeKinds.RunsAs)
            .Where(runsAs => !IsThisApp(graph.Find(runsAs.From)) && !IsIdentityItself(graph.Find(runsAs.From)))
            .Select(runsAs => new Grant(runsAs.From, runsAs, ""))
            .ToList();
    }

    private bool IsThisApp(CloudNode? resource)
    {
        return resource != null
            && resource.IsResourceType(AppServiceType)
            && string.Equals(resource.Name, _ownIdentity.AppName, StringComparison.OrdinalIgnoreCase);
    }

    /// A scan links the Azure resource of an identity to the identity, like a machine that runs as it.
    private static bool IsIdentityItself(CloudNode? resource)
    {
        return resource?.IsResourceType(ResourceTypes.ManagedIdentity) == true;
    }

    private static bool IsInSight(StorageAccessHolder reader, Snapshot snapshot, CloudNode? storage)
    {
        string roleArea = reader.IsEligible ? ScanAreas.EligibleRoles : ScanAreas.AzureRoles;
        return storage != null
            && snapshot.IsAreaComplete(ScanAreas.Resources)
            && snapshot.IsAreaComplete(roleArea)
            && (reader.ThroughGroup == null || snapshot.IsAreaComplete(ScanAreas.Principals));
    }

    private string? DescribeProblem(Snapshot snapshot, CloudNode? storage, CloudNode? vault)
    {
        List<string> problems = [];
        if (storage == null)
        {
            problems.Add(
                $"The storage account {_container.StorageAccount} is not in the scan, so nobody checks who can read it."
            );
        }
        if (vault == null)
        {
            problems.Add(
                $"The vault {_encryptionKey.Vault} is not in the scan, so nobody checks who can use its key."
            );
        }
        List<string> incompleteAreas = NeededAreas
            .Where(area => !snapshot.IsAreaComplete(area))
            .ToList();
        if (incompleteAreas.Count > 0)
        {
            problems.Add(
                $"Someone may be missing, because this was not read completely: {string.Join(", ", incompleteAreas)}."
            );
        }
        return problems.Count == 0 ? null : string.Join(" ", problems);
    }

    private void AddStorageGrants(
        TenantGraph graph,
        CloudNode storage,
        string? ownNodeID,
        List<Grant> readGrants,
        List<Grant> possibleGrants
    )
    {
        bool keysWork = !storage.IsSettingFalse(SettingNames.SharedKeyAccess);
        string blobService = storage.ID + "/blobservices/default";
        List<string> childScopes =
        [
            blobService, $"{blobService}/containers/{_container.Container.ToLowerInvariant()}",
        ];
        foreach (CloudEdge assignment in GetAssignments(graph, storage, childScopes))
        {
            CloudNode? role = graph.GetRole(assignment);
            if (role == null)
            {
                possibleGrants.AddRange(
                    Expand(graph, assignment, "holds a role the scan could not read", ownNodeID)
                );
                continue;
            }
            // Account keys belong to the whole account, so a role on one container never gives them.
            bool listsKeys =
                !childScopes.Contains(assignment.To)
                && AccountKeyActions.Any(action => RolePower.AllowsAction(role, action));
            if (RolePower.AllowsData(role, ReadBlobs))
            {
                readGrants.AddRange(Expand(graph, assignment, "can read the files", ownNodeID));
            }
            else if (keysWork && listsKeys)
            {
                readGrants.AddRange(
                    Expand(graph, assignment, "can read the account keys, which open every file", ownNodeID)
                );
            }
            else if (RolePower.AllowsAction(role, RolePower.AssignRoles))
            {
                possibleGrants.AddRange(Expand(graph, assignment, "can give out roles", ownNodeID));
            }
            else if (listsKeys && RolePower.AllowsAction(role, ChangeStorage))
            {
                possibleGrants.AddRange(
                    Expand(graph, assignment, "can turn the account keys back on", ownNodeID)
                );
            }
        }
    }

    private List<Grant> FindKeyGrants(TenantGraph graph, CloudNode vault, string? ownNodeID)
    {
        List<CloudEdge> keyGrants;
        if (vault.IsSettingTrue(SettingNames.RbacAuthorization))
        {
            string keyScope = $"{vault.ID}/keys/{_encryptionKey.Key.ToLowerInvariant()}";
            keyGrants = GetAssignments(graph, vault, [keyScope])
                .Where(assignment => AllowsKeyUse(graph.GetRole(assignment)))
                .ToList();
        }
        else
        {
            keyGrants = graph
                .GetIncoming(vault.ID, EdgeKinds.AccessPolicy)
                .Where(AllowsKeyUse)
                .ToList();
        }
        return keyGrants
            .SelectMany(grant => Expand(graph, grant, "can use the key", ownNodeID))
            .ToList();
    }

    private static bool AllowsKeyUse(CloudNode? role)
    {
        return role != null && UseKeyActions.Any(action => RolePower.AllowsData(role, action));
    }

    private static bool AllowsKeyUse(CloudEdge accessPolicy)
    {
        string permissions = accessPolicy.Settings.GetValueOrDefault(SettingNames.Permissions) ?? "";
        return permissions.ToLowerInvariant().Split(' ').Any(UseKeyPermissions.Contains);
    }

    private static List<CloudEdge> GetAssignments(
        TenantGraph graph,
        CloudNode resource,
        List<string> childScopes
    )
    {
        return graph
            .GetScopeChain(resource.ID)
            .Concat(childScopes)
            .SelectMany(scopeID => graph.GetIncoming(scopeID, EdgeKinds.Role))
            .ToList();
    }

    /// A role on a group counts for everyone in it, so that a new member is noticed too.
    private static List<Grant> Expand(
        TenantGraph graph,
        CloudEdge assignment,
        string ability,
        string? ownNodeID
    )
    {
        List<Grant> grants = [];
        HashSet<string> seenIDs = [assignment.From];
        Queue<string> idsToVisit = new([assignment.From]);
        while (idsToVisit.TryDequeue(out string? principalID))
        {
            List<CloudEdge> members = graph.GetIncoming(principalID, EdgeKinds.Member);
            foreach (CloudEdge member in members.Where(member => seenIDs.Add(member.From)))
            {
                idsToVisit.Enqueue(member.From);
            }
            // A group without visible members still gets a line, rather than hiding the role.
            bool isEmptyHolder = members.Count == 0 && principalID == assignment.From;
            bool isGroup = graph.Find(principalID)?.Type == NodeTypes.Group;
            if ((!isGroup || isEmptyHolder) && principalID != ownNodeID)
            {
                grants.Add(new Grant(principalID, assignment, ability));
            }
        }
        return grants;
    }

    private static List<StorageAccessHolder> ToHolders(
        TenantGraph graph,
        List<Grant> grants,
        Func<Grant, string, bool?> canUseKey
    )
    {
        return grants
            .Select(grant =>
            {
                CloudEdge assignment = grant.Assignment;
                string holderKey = string.Join('|', grant.PrincipalID, assignment.Key);
                return new StorageAccessHolder(
                    holderKey,
                    graph.GetName(grant.PrincipalID),
                    assignment.Label,
                    assignment.To == CloudIDs.RootScope ? "the whole tenant" : graph.GetName(assignment.To),
                    grant.PrincipalID == assignment.From ? null : graph.GetName(assignment.From),
                    assignment.State == CloudEdge.EligibleState,
                    canUseKey(grant, holderKey),
                    Explain(graph, grant)
                );
            })
            .DistinctBy(holder => holder.Key)
            .OrderByDescending(holder => holder.CanUseKey == true)
            .ThenBy(holder => holder.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string Explain(TenantGraph graph, Grant grant)
    {
        CloudEdge assignment = grant.Assignment;
        string name = graph.GetName(grant.PrincipalID);
        if (assignment.Kind == EdgeKinds.RunsAs)
        {
            return $"{name} runs as EZCloudMap’s own identity, so it can do everything EZCloudMap can.";
        }
        string scope = assignment.To == CloudIDs.RootScope ? "the whole tenant" : graph.GetName(assignment.To);
        string route =
            grant.PrincipalID == assignment.From ? "" : $", through the group {graph.GetName(assignment.From)}";
        string activation = assignment.State == CloudEdge.EligibleState ? ", after activating the role" : "";
        return $"{name} {grant.Ability} as {assignment.Label} on {scope}{route}{activation}.";
    }

    private static CloudNode? FindByName(TenantGraph graph, string resourceType, string name)
    {
        return graph
            .GetResources(resourceType)
            .Find(resource => string.Equals(resource.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    private class Grant
    {
        public string PrincipalID { get; }
        public CloudEdge Assignment { get; }
        public string Ability { get; }

        public Grant(string principalID, CloudEdge assignment, string ability)
        {
            PrincipalID = principalID;
            Assignment = assignment;
            Ability = ability;
        }
    }
}
