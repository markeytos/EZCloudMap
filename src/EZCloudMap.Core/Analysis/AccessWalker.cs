using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// Answers one question at a time: from this box, what comes next, and what comes before?
public class AccessWalker
{
    /// Every group that isn't protected by Entra, for whoever may change the members of any of them.
    public const string OrdinaryGroups = "tenant:ordinary-groups";

    /// Everyone without an admin role in Entra, for whoever may set their passwords.
    public const string OrdinaryUsers = "tenant:ordinary-users";

    private const string ConditionalMark = "conditional";
    // Can't appear in a role name, unlike anything you can type.
    private const char KeySeparator = '\u001f';
    private const string RoleGrantPrefix = "grant";
    private const string PolicyGrantPrefix = "policy";
    private const string CredentialsPrefix = "credentials";

    private readonly TenantGraph _graph;
    private readonly Dictionary<string, NetworkExposure> _exposures;
    private readonly ILookup<string, CloudNode> _resourcesByScope;
    private readonly List<MapLink> _internetTargets;
    private readonly Dictionary<string, List<MapLink>> _roleTargetsByKey = [];
    private readonly ILookup<string, CloudNode> _limitedRolesByPrincipal;

    public AccessWalker(TenantGraph graph)
    {
        _graph = graph;
        _exposures = NetworkExposureFinder
            .FindAll(graph)
            .ToDictionary(exposure => exposure.Resource.ID);
        _resourcesByScope = graph
            .GetNodes(NodeTypes.Resource)
            .Where(graph.IsWorthShowing)
            .OrderByDescending(TenantGraph.IsSensitive)
            .ThenBy(resource => resource.Name, StringComparer.OrdinalIgnoreCase)
            .SelectMany(resource =>
                graph.GetScopeChain(resource.ID).Select(scopeID => KeyValuePair.Create(scopeID, resource))
            )
            .ToLookup(pair => pair.Key, pair => pair.Value);
        _internetTargets = FindInternetTargets();
        _limitedRolesByPrincipal = graph
            .GetNodes(NodeTypes.DirectoryRole)
            .Where(role => TakeoverAccess.GetControlledPrincipal(role) != null)
            .ToLookup(role => TakeoverAccess.GetControlledPrincipal(role)!);
    }

    public List<MapLink> GetNext(string key)
    {
        if (key == CloudIDs.Internet)
        {
            return _internetTargets;
        }
        if (key == OrdinaryGroups)
        {
            return GetOrdinaryGroups()
                .Select(group => new MapLink(key, group.ID, "can join", AccessLevel.TakeOver))
                .ToList();
        }
        if (key == OrdinaryUsers)
        {
            return _graph
                .GetNodes(NodeTypes.User)
                .Where(user => CanAnyoneReset(user) && GetPrincipalAccess(user).Count > 0)
                .Select(user => new MapLink(key, user.ID, "can sign in as", AccessLevel.TakeOver))
                .ToList();
        }
        string[] keyParts = key.Split(KeySeparator);
        switch (keyParts[0])
        {
            case RoleGrantPrefix:
                return GetRoleTargets(key, keyParts);
            case PolicyGrantPrefix:
                return [MakePolicyLink(key, keyParts[1], keyParts[2])];
        }
        if (_graph.FindSharedCertificate(key) is { } sharedCertificate)
        {
            return sharedCertificate
                .Apps.Select(app => new MapLink(key, app.ID, "signs in as", AccessLevel.TakeOver))
                .ToList();
        }
        CloudNode? node = _graph.Find(key);
        if (node == null)
        {
            return [];
        }
        if (NodeTypes.IsPrincipal(node.Type))
        {
            return GetPrincipalAccess(node);
        }
        if (TakeoverAccess.IsTakeover(node))
        {
            return [new MapLink(key, CloudIDs.EveryApp, "can take over", AccessLevel.TakeOver)];
        }
        if (TakeoverAccess.GetControlledPrincipal(node) is { } controlledID)
        {
            return CanControl(controlledID) ? [MakeControlLink(key, controlledID)] : [];
        }
        if (TakeoverAccess.ManagesGroups(node) || TakeoverAccess.ResetsPasswords(node))
        {
            List<MapLink> links = [];
            if (TakeoverAccess.ManagesGroups(node))
            {
                links.Add(new MapLink(key, OrdinaryGroups, "manages", AccessLevel.TakeOver));
            }
            if (TakeoverAccess.ResetsPasswords(node))
            {
                links.Add(new MapLink(key, OrdinaryUsers, "resets passwords", AccessLevel.TakeOver));
                links.AddRange(
                    _graph
                        .GetNodes(NodeTypes.User)
                        .Where(user => IsResetOnlyBySome(node, user) && GetPrincipalAccess(user).Count > 0)
                        .Select(user => new MapLink(key, user.ID, "resets password", AccessLevel.TakeOver))
                );
            }
            return links;
        }
        if (node.Type == NodeTypes.Resource)
        {
            return _graph
                .GetOutgoing(key, EdgeKinds.RunsAs)
                .Select(edge => new MapLink(key, edge.To, "runs as", AccessLevel.TakeOver))
                .ToList();
        }
        return [];
    }

    public List<MapLink> GetPrevious(string key, bool isStart)
    {
        if (key == CloudIDs.EveryApp)
        {
            return GetHeldTenantAccess(TakeoverAccess.IsTakeover)
                .Select(node => new MapLink(node.ID, key, "can take over", AccessLevel.TakeOver))
                .ToList();
        }
        if (key == OrdinaryGroups)
        {
            return GetHeldTenantAccess(TakeoverAccess.ManagesGroups)
                .Select(node => new MapLink(node.ID, key, "manages", AccessLevel.TakeOver))
                .ToList();
        }
        if (key == OrdinaryUsers)
        {
            return GetHeldTenantAccess(TakeoverAccess.ResetsPasswords)
                .Select(node => new MapLink(node.ID, key, "resets passwords", AccessLevel.TakeOver))
                .ToList();
        }
        string[] keyParts = key.Split(KeySeparator);
        switch (keyParts[0])
        {
            case RoleGrantPrefix:
                return GetRoleHolders(key, keyParts);
            case PolicyGrantPrefix:
                return _graph
                    .GetIncoming(keyParts[1], EdgeKinds.AccessPolicy)
                    .Where(edge => GetPermissions(edge) == keyParts[2])
                    .Select(edge => new MapLink(edge.From, key, "named in", AccessLevel.Change))
                    .ToList();
        }
        CloudNode? node = _graph.Find(key);
        if (node == null)
        {
            return [];
        }
        if (NodeTypes.IsPrincipal(node.Type))
        {
            List<MapLink> controllers = GetControllers(node);
            return isStart ? [.. controllers, .. GetTenantAdminLink(key)] : controllers;
        }
        if (node.Type is NodeTypes.DirectoryRole or NodeTypes.GraphPermission)
        {
            return GetHolderEdges(node)
                .Select(edge => new MapLink(edge.From, key, GetHoldLabel(edge.State), AccessLevel.Change))
                .ToList();
        }
        List<MapLink> links = _internetTargets.Where(link => link.ToKey == key).ToList();
        if (!NodeTypes.IsScope(node.Type))
        {
            return links;
        }
        // On the way to somewhere else, only taking a resource over helps. Changing it doesn't.
        return isStart
            ? [.. links, .. GetGrantsOn(node), .. GetTenantAdminLink(key)]
            : [.. links, .. GetGrantsOn(node).Where(link => link.Level == AccessLevel.TakeOver)];
    }

    public MapBox Describe(string key)
    {
        if (key == CloudIDs.Internet)
        {
            return new MapBox(
                key,
                "Internet",
                "any address",
                BoxTone.Risky,
                "Counts settings that allow every address. Nothing is port-scanned."
            );
        }
        if (key == CloudIDs.EveryApp)
        {
            return new MapBox(
                key,
                "The whole tenant",
                "every app and identity",
                BoxTone.Risky,
                "Whoever reaches this can add a credential to any app or give out any role, so it leads to everything. That includes every Azure subscription."
            );
        }
        if (key == OrdinaryGroups)
        {
            return new MapBox(
                key,
                "Any ordinary group",
                "can change its members",
                BoxTone.Risky,
                "Whoever reaches this can join any group that isn’t protected for Entra roles, and gets whatever that group has."
            );
        }
        if (key == OrdinaryUsers)
        {
            return new MapBox(
                key,
                "Anyone without an admin role",
                "can set their password",
                BoxTone.Risky,
                "Whoever reaches this can set a new password for anyone who has no admin role in Entra, or only a harmless one. MFA still protects an account that requires it."
            );
        }
        string[] keyParts = key.Split(KeySeparator);
        switch (keyParts[0])
        {
            case RoleGrantPrefix:
                return DescribeRoleGrant(key, keyParts);
            case PolicyGrantPrefix:
                return new MapBox(
                    key,
                    "Access policy",
                    keyParts[2] == "" ? "no permissions" : Shorten(keyParts[2]),
                    BoxTone.Grant,
                    $"A Key Vault access policy on {_graph.GetName(keyParts[1])}. It allows: {keyParts[2]}."
                );
            case CredentialsPrefix:
                return DescribeCredentials(key, keyParts[1]);
        }
        if (_graph.FindSharedCertificate(key) is { } sharedCertificate)
        {
            string appNames = string.Join(", ", sharedCertificate.Apps.Select(app => app.Name));
            return new MapBox(
                key,
                "Certificate " + sharedCertificate.Name,
                $"shared by {sharedCertificate.Apps.Count} apps",
                BoxTone.Risky,
                $"One private key signs in as {appNames}. Whoever gets it from one of them has them all."
            );
        }
        CloudNode? node = _graph.Find(key);
        return node == null
            ? new MapBox(key, key, "not in this snapshot", BoxTone.Normal, "")
            : DescribeNode(key, node);
    }

    public int CountResourcesThatMayBeOpen()
    {
        return _exposures.Values.Count(exposure =>
            exposure.PossiblyOpenPorts.Count > 0
            || (
                !exposure.IsKnown
                && !exposure.IsOpenToAnyone
                && ResourceTypes.HasSeparateRules.Any(exposure.Resource.IsResourceType)
            )
        );
    }

    public int CountOpenWebApps()
    {
        return _exposures.Values.Count(exposure =>
            exposure.IsOpenToAnyone && exposure.Resource.IsResourceType(ResourceTypes.WebApp)
        );
    }

    private List<MapLink> FindInternetTargets()
    {
        List<MapLink> targets = [];
        foreach (NetworkExposure exposure in _exposures.Values.Where(exposure => exposure.IsOpenToAnyone))
        {
            // Most are meant to be public, so the map only counts them.
            if (exposure.Resource.IsResourceType(ResourceTypes.WebApp))
            {
                continue;
            }
            bool hasOpenPort = exposure.OpenManagementPorts.Count > 0;
            string label = hasOpenPort
                ? NetworkExposureFinder.ManagementPorts[exposure.OpenManagementPorts[0]]
                : "network open";
            targets.Add(
                new MapLink(
                    CloudIDs.Internet,
                    exposure.Resource.ID,
                    label,
                    hasOpenPort ? AccessLevel.TakeOver : AccessLevel.None
                )
            );
        }
        return targets.OrderByDescending(target => target.Level).ToList();
    }

    private List<MapLink> GetPrincipalAccess(CloudNode principal)
    {
        List<MapLink> links = _graph
            .GetOutgoing(principal.ID, EdgeKinds.Member)
            .Select(edge => new MapLink(principal.ID, edge.To, "member of", AccessLevel.TakeOver))
            .ToList();
        links.AddRange(
            _graph
                .GetOutgoing(principal.ID, EdgeKinds.Owner)
                .Select(edge => new MapLink(principal.ID, edge.To, "owner of", AccessLevel.TakeOver))
        );
        links.AddRange(
            _graph
                .GetOutgoing(principal.ID, EdgeKinds.Role)
                .Select(edge => new MapLink(
                    principal.ID,
                    GetRoleGrantKey(edge),
                    GetHoldLabel(edge.State),
                    AccessLevel.Change
                ))
        );
        links.AddRange(
            _graph
                .GetOutgoing(principal.ID, EdgeKinds.AccessPolicy)
                .Select(edge => new MapLink(
                    principal.ID,
                    GetPolicyGrantKey(edge),
                    "named in",
                    AccessLevel.Change
                ))
        );
        links.AddRange(
            _graph
                .GetOutgoing(principal.ID, EdgeKinds.DirectoryRole)
                .Select(edge => new MapLink(
                    principal.ID,
                    edge.To,
                    GetHoldLabel(edge.State),
                    AccessLevel.Change
                ))
        );
        links.AddRange(
            _graph
                .GetOutgoing(principal.ID, EdgeKinds.GraphPermission)
                .Select(edge => new MapLink(principal.ID, edge.To, "granted", AccessLevel.Change))
        );
        return links;
    }

    private List<MapLink> GetRoleTargets(string key, string[] keyParts)
    {
        if (!_roleTargetsByKey.TryGetValue(key, out List<MapLink>? targets))
        {
            targets = FindRoleTargets(key, keyParts);
            _roleTargetsByKey[key] = targets;
        }
        return targets;
    }

    private List<MapLink> FindRoleTargets(string key, string[] keyParts)
    {
        string scopeID = keyParts[1];
        CloudNode? role = _graph.Find(keyParts[2]);
        bool hasCondition = keyParts[4] == ConditionalMark;
        List<MapLink> targets = [];
        foreach (CloudNode resource in _resourcesByScope[scopeID])
        {
            RolePower power = AccessGrant.GetPower(_graph, role, resource, hasCondition);
            if (power.Level != AccessLevel.None)
            {
                targets.Add(new MapLink(key, resource.ID, power.Description, power.Level));
            }
        }
        // A database can have an identity of its own, and still be a part of its server.
        if (_graph.GetResourceAround(scopeID) is { } resourceAround)
        {
            RolePower partPower = RolePower.GetInside(role, resourceAround, scopeID, hasCondition);
            if (partPower.Level != AccessLevel.None || targets.Count == 0)
            {
                targets.Add(new MapLink(key, resourceAround.ID, partPower.Description, partPower.Level));
            }
        }
        if (targets.Count > 0)
        {
            return targets.OrderByDescending(target => target.Level).ToList();
        }
        CloudNode? scope = _graph.Find(scopeID);
        if (scope == null)
        {
            return [];
        }
        RolePower scopePower = RolePower.Get(role, scope, hasCondition);
        return [new MapLink(key, scopeID, scopePower.Description, scopePower.Level)];
    }

    private List<MapLink> GetGrantsOn(CloudNode target)
    {
        return AccessGrant
            .ListFor(_graph, target)
            .Where(grant => grant.Power.Level != AccessLevel.None)
            .Select(grant => new MapLink(
                grant.Edge.Kind == EdgeKinds.Role
                    ? GetRoleGrantKey(grant.Edge)
                    : GetPolicyGrantKey(grant.Edge),
                target.ID,
                grant.Power.Description,
                grant.Power.Level
            ))
            .DistinctBy(link => link.FromKey)
            .OrderByDescending(link => link.Level)
            .ToList();
    }

    private List<MapLink> GetTenantAdminLink(string targetKey)
    {
        return GetHeldTenantAccess(TakeoverAccess.IsTakeover).Count == 0
            ? []
            : [new MapLink(CloudIDs.EveryApp, targetKey, "can let itself in", AccessLevel.TakeOver)];
    }

    /// Whether whoever gets here over this link can go further. Reading a machine's settings or a
    /// storage account's files doesn't let anyone act as its identity.
    public bool LeadsOn(MapLink link)
    {
        bool isResource = _graph.Find(link.ToKey)?.Type == NodeTypes.Resource;
        return isResource ? link.Level == AccessLevel.TakeOver : link.Level != AccessLevel.None;
    }

    /// Entra roles and Graph permissions of one kind that somebody actually has.
    private List<CloudNode> GetHeldTenantAccess(Func<CloudNode, bool> isWanted)
    {
        return _graph
            .GetNodes(NodeTypes.DirectoryRole)
            .Concat(_graph.GetNodes(NodeTypes.GraphPermission))
            .Where(node => isWanted(node) && GetHolderEdges(node).Count > 0)
            .ToList();
    }

    private List<CloudEdge> GetHolderEdges(CloudNode tenantAccess)
    {
        return _graph.GetIncoming(
            tenantAccess.ID,
            tenantAccess.Type == NodeTypes.DirectoryRole ? EdgeKinds.DirectoryRole : EdgeKinds.GraphPermission
        );
    }

    private List<CloudNode> GetOrdinaryGroups()
    {
        return _graph
            .GetNodes(NodeTypes.Group)
            .Where(group => IsOrdinaryGroup(group) && GetPrincipalAccess(group).Count > 0)
            .ToList();
    }

    private bool CanAnyoneReset(CloudNode user)
    {
        return !IsProtectedByAGroup(user) && TakeoverAccess.IsResettableByAll(GetEntraRoles(user));
    }

    /// Microsoft lets some of the roles that reset passwords do it for more people than others.
    private bool IsResetOnlyBySome(CloudNode resettingRole, CloudNode user)
    {
        List<CloudNode> heldRoles = GetEntraRoles(user);
        return TakeoverAccess.CanReset(resettingRole, heldRoles)
            && !TakeoverAccess.IsResettableByAll(heldRoles)
            && !IsProtectedByAGroup(user)
            // Resetting your own password leads nowhere new.
            && GetHolderEdges(resettingRole).Any(edge => edge.From != user.ID);
    }

    private List<CloudNode> GetEntraRoles(CloudNode user)
    {
        return _graph
            .GetOutgoing(user.ID, EdgeKinds.DirectoryRole)
            // A role that isn't active yet doesn't protect the account from a reset.
            .Where(edge => edge.State == CloudEdge.ActiveState)
            .Select(edge => _graph.Find(edge.To) ?? new CloudNode(edge.To, NodeTypes.DirectoryRole, edge.Label))
            .ToList();
    }

    /// Members and owners of a group that can hold Entra roles are protected as if they held one.
    private bool IsProtectedByAGroup(CloudNode user)
    {
        return _graph.GetGroupsOf(user.ID).Any(group => !IsOrdinaryGroup(group))
            || _graph
                .GetOutgoing(user.ID, EdgeKinds.Owner)
                .Select(edge => _graph.Find(edge.To))
                .Any(owned => owned?.Type == NodeTypes.Group && !IsOrdinaryGroup(owned));
    }

    /// A role over one group can’t change the members of a protected one either.
    private bool CanControl(string principalID)
    {
        return _graph.Find(principalID) is not { Type: NodeTypes.Group } group || IsOrdinaryGroup(group);
    }

    private MapLink MakeControlLink(string roleID, string principalID)
    {
        bool isGroup = _graph.Find(principalID)?.Type == NodeTypes.Group;
        return new MapLink(roleID, principalID, isGroup ? "manages" : "can sign in as", AccessLevel.TakeOver);
    }

    private bool IsOrdinaryGroup(CloudNode group)
    {
        // Entra only lets protected groups hold Entra roles, so holding one says it is protected.
        return !group.IsSettingTrue(SettingNames.RoleAssignable)
            && _graph.GetOutgoing(group.ID, EdgeKinds.DirectoryRole).Count == 0;
    }

    private List<MapLink> GetRoleHolders(string key, string[] keyParts)
    {
        return _graph
            .GetIncoming(keyParts[1], EdgeKinds.Role)
            .Where(edge => GetRoleGrantKey(edge) == key)
            .Select(edge => new MapLink(edge.From, key, GetHoldLabel(edge.State), AccessLevel.Change))
            .ToList();
    }

    private List<MapLink> GetControllers(CloudNode principal)
    {
        List<MapLink> links = _graph
            .GetIncoming(principal.ID, EdgeKinds.Member)
            .Select(edge => new MapLink(edge.From, principal.ID, "member of", AccessLevel.TakeOver))
            .ToList();
        links.AddRange(
            _graph
                .GetIncoming(principal.ID, EdgeKinds.Owner)
                .Select(edge => new MapLink(edge.From, principal.ID, "owner of", AccessLevel.TakeOver))
        );
        links.AddRange(
            _graph
                .GetIncoming(principal.ID, EdgeKinds.RunsAs)
                .Select(edge => new MapLink(edge.From, principal.ID, "runs as", AccessLevel.TakeOver))
        );
        links.AddRange(
            _graph
                .SharedCertificates.Where(certificate =>
                    certificate.Apps.Any(app => app.ID == principal.ID)
                )
                .Select(certificate => new MapLink(
                    certificate.ID,
                    principal.ID,
                    "signs in as",
                    AccessLevel.TakeOver
                ))
        );
        if (
            principal.Type == NodeTypes.Group
            && IsOrdinaryGroup(principal)
            && GetHeldTenantAccess(TakeoverAccess.ManagesGroups).Count > 0
        )
        {
            links.Add(new MapLink(OrdinaryGroups, principal.ID, "can join", AccessLevel.TakeOver));
        }
        if (principal.Type == NodeTypes.User)
        {
            List<CloudNode> resettingAccess = GetHeldTenantAccess(TakeoverAccess.ResetsPasswords);
            if (resettingAccess.Count > 0 && CanAnyoneReset(principal))
            {
                links.Add(new MapLink(OrdinaryUsers, principal.ID, "can sign in as", AccessLevel.TakeOver));
            }
            links.AddRange(
                resettingAccess
                    .Where(access => IsResetOnlyBySome(access, principal))
                    .Select(access => new MapLink(access.ID, principal.ID, "resets password", AccessLevel.TakeOver))
            );
        }
        links.AddRange(
            _limitedRolesByPrincipal[principal.ID]
                .Where(role => CanControl(principal.ID) && GetHolderEdges(role).Count > 0)
                .Select(role => MakeControlLink(role.ID, principal.ID))
        );
        if (GetStealableCredentials(principal.ID).Count > 0)
        {
            links.Add(
                new MapLink(
                    CredentialsPrefix + KeySeparator + principal.ID,
                    principal.ID,
                    "signs in",
                    AccessLevel.TakeOver
                )
            );
        }
        return links;
    }

    private List<CloudNode> GetStealableCredentials(string principalID)
    {
        return _graph
            .GetIncoming(principalID, EdgeKinds.Credential)
            .Select(edge => _graph.Find(edge.From))
            .Where(credential =>
                credential != null
                && credential.GetSetting(SettingNames.CredentialType) != CredentialTypes.Federated
                && !IsExpired(credential)
                // Shared certificates get a box of their own, which shows every app they open.
                && _graph.FindSharedCertificate(credential.ID) == null
            )
            .Select(credential => credential!)
            .ToList();
    }

    private bool IsExpired(CloudNode credential)
    {
        return credential.GetDate(SettingNames.ExpiresOn) < _graph.Snapshot.ScannedAt;
    }

    private static MapLink MakePolicyLink(string key, string vaultID, string permissions)
    {
        RolePower power = RolePower.ForAccessPolicy(permissions);
        return new MapLink(key, vaultID, power.Description, power.Level);
    }

    private static string GetHoldLabel(string assignmentState)
    {
        return assignmentState == CloudEdge.EligibleState ? "can activate" : "holds";
    }

    private static string GetPermissions(CloudEdge policyEdge)
    {
        return policyEdge.Settings.GetValueOrDefault(SettingNames.Permissions) ?? "";
    }

    private static string GetRoleGrantKey(CloudEdge edge)
    {
        return string.Join(
            KeySeparator,
            RoleGrantPrefix,
            edge.To,
            edge.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID),
            edge.Label,
            AccessGrant.HasCondition(edge) ? ConditionalMark : ""
        );
    }

    private static string GetPolicyGrantKey(CloudEdge edge)
    {
        return string.Join(KeySeparator, PolicyGrantPrefix, edge.To, GetPermissions(edge));
    }

    private MapBox DescribeRoleGrant(string key, string[] keyParts)
    {
        string scopeName = _graph.GetName(keyParts[1]);
        CloudNode? role = _graph.Find(keyParts[2]);
        bool canAssignRoles = role != null && RolePower.AllowsAction(role, RolePower.AssignRoles);
        bool hasCondition =
            keyParts[4] == ConditionalMark || role?.GetSetting(SettingNames.Condition) != null;
        string explanation = canAssignRoles && !hasCondition
            ? $"{keyParts[3]} on {scopeName} can give out roles, so it can reach everything below it."
            : $"{keyParts[3]} on {scopeName} applies to everything below it.";
        if (hasCondition)
        {
            explanation += " A condition limits it, which EZCloudMap doesn’t evaluate. Check it in the Azure portal.";
        }
        return new MapBox(key, keyParts[3], "on " + scopeName, BoxTone.Grant, explanation);
    }

    private MapBox DescribeCredentials(string key, string principalID)
    {
        List<CloudNode> credentials = GetStealableCredentials(principalID);
        int secretCount = credentials.Count(credential =>
            credential.GetSetting(SettingNames.CredentialType) == CredentialTypes.Secret
        );
        int certificateCount = credentials.Count - secretCount;
        List<string> parts = [];
        if (secretCount > 0)
        {
            parts.Add(secretCount == 1 ? "1 client secret" : $"{secretCount} client secrets");
        }
        if (certificateCount > 0)
        {
            parts.Add(certificateCount == 1 ? "1 certificate" : $"{certificateCount} certificates");
        }
        return new MapBox(
            key,
            string.Join(", ", parts),
            "whoever has it signs in",
            secretCount > 0 ? BoxTone.Risky : BoxTone.Normal,
            $"Anyone who gets hold of one of these can sign in as {_graph.GetName(principalID)}."
        );
    }

    private MapBox DescribeNode(string key, CloudNode node)
    {
        switch (node.Type)
        {
            case NodeTypes.User:
                bool isGuest = node.GetSetting(SettingNames.UserType) == "Guest";
                return new MapBox(
                    key,
                    node.Name,
                    isGuest ? "guest user" : "user",
                    isGuest ? BoxTone.Risky : BoxTone.Normal,
                    isGuest
                        ? "A guest signs in with an account that another organization manages."
                        : "A user in this tenant."
                );
            case NodeTypes.Group when node.GetSetting(SettingNames.State) == EntraCollector.ForeignState:
                return new MapBox(
                    key,
                    node.Name,
                    "group of a partner company",
                    BoxTone.Risky,
                    "A partner has access through this group. Its members live in the partner’s own tenant, so we can’t see who they are."
                );
            case NodeTypes.Group:
                int memberCount = _graph.GetMembers(node.ID).Count;
                return new MapBox(
                    key,
                    node.Name,
                    $"group, {memberCount} {(memberCount == 1 ? "member" : "members")}",
                    BoxTone.Normal,
                    $"{memberCount} after counting nested groups. Every one of them gets what this group has."
                );
            case NodeTypes.App:
                return new MapBox(
                    key,
                    node.Name,
                    node.IsSettingTrue(SettingNames.ForeignApp) ? "app from another tenant" : "app",
                    BoxTone.Normal,
                    "An app registration or enterprise app. Its owners can add a credential and sign in as it."
                );
            case NodeTypes.ManagedIdentity:
                return new MapBox(
                    key,
                    node.Name,
                    "managed identity",
                    BoxTone.Normal,
                    "It has no credential to steal, but anyone who controls the resource can use it."
                );
            case NodeTypes.UnknownPrincipal:
                return new MapBox(
                    key,
                    node.Name,
                    "no longer in Entra",
                    BoxTone.Risky,
                    "This access was left behind when the identity was deleted. Remove it."
                );
            case NodeTypes.GraphPermission:
                return new MapBox(
                    key,
                    node.Name,
                    "Graph permission",
                    TakeoverAccess.IsTakeover(node) ? BoxTone.Risky : BoxTone.Grant,
                    "Lets an app call Microsoft Graph on its own, without a signed-in user."
                );
            case NodeTypes.DirectoryRole:
                return new MapBox(
                    key,
                    node.Name,
                    "Entra role",
                    TakeoverAccess.IsTakeover(node) ? BoxTone.Risky : BoxTone.Grant,
                    "A role over the Entra tenant itself, not over Azure resources."
                );
            case NodeTypes.Resource:
                return DescribeResource(key, node);
            default:
                return new MapBox(key, node.Name, GetScopeName(node.Type), BoxTone.Normal, "");
        }
    }

    private MapBox DescribeResource(string key, CloudNode resource)
    {
        NetworkExposure? exposure = _exposures.GetValueOrDefault(resource.ID);
        string friendlyType = ResourceTypes.GetFriendlyName(
            resource.GetSetting(SettingNames.ResourceType)
        );
        string explanation =
            exposure == null
                ? $"{friendlyType} in {_graph.GetSubscriptionName(resource.ID)}."
                : $"{friendlyType} in {_graph.GetSubscriptionName(resource.ID)}. Reachable from: {exposure.AllowedFrom}.";
        bool isRisky = exposure?.IsOpenToAnyone == true;
        return new MapBox(
            key,
            resource.Name,
            friendlyType,
            isRisky ? BoxTone.Risky : BoxTone.Normal,
            explanation
        );
    }

    private static string GetScopeName(string nodeType)
    {
        switch (nodeType)
        {
            case NodeTypes.RootScope: return "everything in Azure";
            case NodeTypes.ManagementGroup: return "management group";
            case NodeTypes.Subscription: return "subscription";
            case NodeTypes.ResourceGroup: return "resource group";
            default: return nodeType;
        }
    }

    private static string Shorten(string permissions)
    {
        const int longest = 24;
        return permissions.Length <= longest ? permissions : permissions[..longest].TrimEnd() + "…";
    }
}
