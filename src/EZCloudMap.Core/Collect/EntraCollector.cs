using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class EntraCollector
{
    /// Marks a principal that lives in another tenant, so this directory can't describe it.
    public const string ForeignState = "foreign";
    public const string DeletedState = "deleted";

    private const string GraphAppID = "00000003-0000-0000-c000-000000000000";
    private const string CertificateKeyType = "AsymmetricX509Cert";

    // Graph returns no more related objects than this together with an app, and doesn't say so.
    private const int MostOwnersPerApp = 20;

    private readonly IAzureReader _reader;
    private readonly ConcurrentDictionary<string, string> _nodeIDsByApplicationID = new();
    private readonly ConcurrentDictionary<string, List<JsonElement>> _ownersByApp = new();

    public EntraCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        AreaScan appsScan = new(ScanAreas.Apps);
        await appsScan.TryReadAsync(async () =>
        {
            List<JsonElement> organizations = await _reader.ListGraphAsync(
                "/v1.0/organization?$select=id,displayName",
                cancellationToken
            );
            RequireAny(organizations, "organization");
            JsonElement organization = organizations.First();
            builder.TenantID = organization.GetText("id")!;
            builder.TenantName = organization.GetText("displayName") ?? builder.TenantID;
        });
        List<JsonElement> servicePrincipals = [];
        bool hasServicePrincipals = await appsScan.TryReadAsync(async () =>
        {
            servicePrincipals = await _reader.ListGraphAsync(
                "/v1.0/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,"
                    + "appOwnerOrganizationId,keyCredentials,passwordCredentials&$top=999",
                cancellationToken
            );
            RequireAny(servicePrincipals, "apps");
        });
        if (hasServicePrincipals)
        {
            servicePrincipals.ForEach(servicePrincipal => AddServicePrincipal(builder, servicePrincipal));
            LinkClustersToTheirApps(builder);
            await Task.WhenAll(
                appsScan.TryReadAsync(() =>
                    AddApplicationsAsync(builder, servicePrincipals, cancellationToken)
                ),
                appsScan.TryReadAsync(() => AddGraphPermissionsAsync(builder, cancellationToken)),
                ReadServicePrincipalOwnersAsync(builder, appsScan, cancellationToken)
            );
        }
        builder.AddCoverage(appsScan.GetCoverage());

        await CollectDirectoryRolesAsync(builder, cancellationToken);

        AreaScan principalsScan = new(ScanAreas.Principals);
        await AddGroupMembersAsync(builder, principalsScan, cancellationToken);
        RemoveUnusedApps(builder);
        AddServicePrincipalOwners(builder);
        await principalsScan.TryReadAsync(() => ResolvePrincipalsAsync(builder, cancellationToken));
        await ReportHiddenMembersAsync(builder, principalsScan);
        builder.AddCoverage(principalsScan.GetCoverage());

        await CollectConditionalAccessAsync(builder, cancellationToken);
    }

    /// Every tenant has these, so an empty answer means that something was held back.
    private static void RequireAny(List<JsonElement> rows, string description)
    {
        if (rows.Count == 0)
        {
            throw new AzureReadException(
                HttpStatusCode.NoContent,
                $"Microsoft Graph returned no {description}, but every tenant has them"
            );
        }
    }

    private static void AddServicePrincipal(SnapshotBuilder builder, JsonElement servicePrincipal)
    {
        string objectID = servicePrincipal.GetText("id")!;
        bool isManagedIdentity =
            servicePrincipal.GetText("servicePrincipalType") == "ManagedIdentity";
        bool isForeign = !string.Equals(
            servicePrincipal.GetText("appOwnerOrganizationId"),
            builder.TenantID,
            StringComparison.OrdinalIgnoreCase
        );
        builder.AddNode(
            new CloudNode(
                CloudIDs.ForEntra(objectID),
                isManagedIdentity ? NodeTypes.ManagedIdentity : NodeTypes.App,
                servicePrincipal.GetText("displayName") ?? objectID
            )
                .With(SettingNames.AppID, servicePrincipal.GetText("appId"))
                .With(SettingNames.Enabled, servicePrincipal.GetText("accountEnabled"))
                .With(SettingNames.ForeignApp, isForeign && !isManagedIdentity ? "true" : null)
        );
        // Azure creates and rotates the certificates of managed identities itself.
        if (!isManagedIdentity)
        {
            AddCredentials(builder, CloudIDs.ForEntra(objectID), objectID, servicePrincipal);
        }
    }

    /// A cluster without a managed identity names an app by its application ID.
    private static void LinkClustersToTheirApps(SnapshotBuilder builder)
    {
        foreach (CloudNode cluster in builder.GetResources(ResourceTypes.Kubernetes))
        {
            string? clusterAppID = cluster.GetSetting(SettingNames.AppID);
            CloudNode? app = builder
                .GetNodes(NodeTypes.App)
                .Find(app =>
                    clusterAppID != null
                    && clusterAppID.Equals(
                        app.GetSetting(SettingNames.AppID),
                        StringComparison.OrdinalIgnoreCase
                    )
                );
            if (app != null)
            {
                builder.AddEdge(new CloudEdge(cluster.ID, app.ID, EdgeKinds.RunsAs, "runs as"));
            }
        }
    }

    private async Task AddApplicationsAsync(
        SnapshotBuilder builder,
        List<JsonElement> servicePrincipals,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, string> objectIDByAppID = servicePrincipals
            .GroupBy(servicePrincipal => servicePrincipal.GetText("appId")!)
            .ToDictionary(sameApp => sameApp.Key, sameApp => sameApp.First().GetText("id")!);
        List<JsonElement> applications = await _reader.ListGraphAsync(
            "/v1.0/applications?$select=id,appId,displayName,keyCredentials,passwordCredentials&$top=100",
            cancellationToken
        );
        await Task.WhenAll(
            applications.Select(async application =>
            {
                string applicationID = application.GetText("id")!;
                string appID = application.GetText("appId")!;
                string nodeID = CloudIDs.ForEntra(
                    objectIDByAppID.GetValueOrDefault(appID) ?? applicationID
                );
                _nodeIDsByApplicationID[applicationID.ToLowerInvariant()] = nodeID;
                builder.AddNodeIfMissing(
                    new CloudNode(
                        nodeID,
                        NodeTypes.App,
                        application.GetText("displayName") ?? appID
                    ).With(SettingNames.AppID, appID)
                );
                AddCredentials(builder, nodeID, applicationID, application);

                List<JsonElement> federatedCredentials = await _reader.ListGraphAsync(
                    $"/v1.0/applications/{applicationID}/federatedIdentityCredentials",
                    cancellationToken
                );
                foreach (JsonElement federatedCredential in federatedCredentials)
                {
                    CloudNode credential = FederatedCredentialMapper.Map(
                        CloudIDs.ForCredential(applicationID, federatedCredential.GetText("id")!),
                        federatedCredential.GetText("name"),
                        federatedCredential,
                        null
                    );
                    AddCredential(builder, nodeID, credential);
                }
                List<JsonElement> owners = await _reader.ListGraphAsync(
                    $"/v1.0/applications/{applicationID}/owners?$select=id",
                    cancellationToken
                );
                owners.ForEach(owner => AddPrincipalEdge(builder, owner, nodeID, EdgeKinds.Owner, "owner of"));
            })
        );
    }

    /// An app has owners in two places: on its registration, and on its service principal here.
    private async Task ReadServicePrincipalOwnersAsync(
        SnapshotBuilder builder,
        AreaScan appsScan,
        CancellationToken cancellationToken
    )
    {
        List<CloudNode> appsWithMoreOwners = [];
        await appsScan.TryReadAsync(async () =>
        {
            // One read for all apps, because most tenants have hundreds and few of them have an owner.
            List<JsonElement> servicePrincipals = await _reader.ListGraphAsync(
                "/v1.0/servicePrincipals?$expand=owners($select=id)&$select=id&$top=999",
                cancellationToken
            );
            foreach (JsonElement servicePrincipal in servicePrincipals)
            {
                string nodeID = CloudIDs.ForEntra(servicePrincipal.GetText("id")!);
                List<JsonElement> owners = servicePrincipal.GetItems("owners");
                _ownersByApp[nodeID] = owners;
                CloudNode? app = builder.FindNode(nodeID);
                if (app != null && owners.Count >= MostOwnersPerApp)
                {
                    appsWithMoreOwners.Add(app);
                }
            }
        });
        await appsScan.ReadEachAsync(
            appsWithMoreOwners,
            async app =>
                _ownersByApp[app.ID] = await _reader.ListGraphAsync(
                    $"/v1.0/servicePrincipals/{app.ID.Split(':').Last()}/owners?$select=id",
                    cancellationToken
                )
        );
    }

    /// Only for apps that hold something, so that an owner alone doesn't keep an unused app.
    private void AddServicePrincipalOwners(SnapshotBuilder builder)
    {
        foreach (KeyValuePair<string, List<JsonElement>> appOwners in _ownersByApp)
        {
            if (builder.FindNode(appOwners.Key) != null)
            {
                appOwners.Value.ForEach(owner =>
                    AddPrincipalEdge(builder, owner, appOwners.Key, EdgeKinds.Owner, "owner of")
                );
            }
        }
    }

    private static void AddCredentials(
        SnapshotBuilder builder,
        string appNodeID,
        string ownerObjectID,
        JsonElement credentialHolder
    )
    {
        foreach (JsonElement keyCredential in credentialHolder.GetItems("keyCredentials"))
        {
            // "Sign" entries are the private half of a SAML pair. Graph never returns their content.
            if (
                keyCredential.GetText("type") != CertificateKeyType
                || keyCredential.GetText("usage") != "Verify"
            )
            {
                continue;
            }
            CloudNode credential = new CloudNode(
                CloudIDs.ForCredential(ownerObjectID, keyCredential.GetText("keyId")!),
                NodeTypes.Credential,
                keyCredential.GetText("displayName") ?? "Certificate"
            )
                .With(SettingNames.CredentialType, CredentialTypes.Certificate)
                .With(SettingNames.StartsOn, keyCredential.GetText("startDateTime"))
                .With(SettingNames.ExpiresOn, keyCredential.GetText("endDateTime"))
                .With(SettingNames.Certificate, keyCredential.GetText("key"));
            AddCredential(builder, appNodeID, credential);
        }
        foreach (JsonElement secret in credentialHolder.GetItems("passwordCredentials"))
        {
            // Graph never returns the secret. The hint is its first three characters, so we skip that too.
            CloudNode credential = new CloudNode(
                CloudIDs.ForCredential(ownerObjectID, secret.GetText("keyId")!),
                NodeTypes.Credential,
                secret.GetText("displayName") ?? "Client secret"
            )
                .With(SettingNames.CredentialType, CredentialTypes.Secret)
                .With(SettingNames.StartsOn, secret.GetText("startDateTime"))
                .With(SettingNames.ExpiresOn, secret.GetText("endDateTime"));
            AddCredential(builder, appNodeID, credential);
        }
    }

    private static void AddCredential(SnapshotBuilder builder, string appNodeID, CloudNode credential)
    {
        builder.AddNode(credential);
        builder.AddEdge(new CloudEdge(credential.ID, appNodeID, EdgeKinds.Credential, "signs in"));
    }

    private async Task AddGraphPermissionsAsync(
        SnapshotBuilder builder,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> graphApps = await _reader.ListGraphAsync(
            $"/v1.0/servicePrincipals?$filter=appId eq '{GraphAppID}'&$select=id,appRoles",
            cancellationToken
        );
        RequireAny(graphApps, "permission list");
        JsonElement graphApp = graphApps.First();
        Dictionary<string, string> permissionByID = graphApp
            .GetItems("appRoles")
            .ToDictionary(role => role.GetText("id")!, role => role.GetText("value") ?? "Unknown");
        List<JsonElement> grants = await _reader.ListGraphAsync(
            $"/v1.0/servicePrincipals/{graphApp.GetText("id")}/appRoleAssignedTo?$top=999",
            cancellationToken
        );
        foreach (JsonElement grant in grants)
        {
            string? permission = permissionByID.GetValueOrDefault(grant.GetText("appRoleId")!);
            if (permission == null)
            {
                continue;
            }
            string permissionNodeID = CloudIDs.ForGraphPermission(permission);
            string principalID = CloudIDs.ForEntra(grant.GetText("principalId")!);
            builder.AddNodeIfMissing(
                new CloudNode(permissionNodeID, NodeTypes.GraphPermission, permission)
            );
            builder.AddNodeIfMissing(
                new CloudNode(
                    principalID,
                    NodeTypes.App,
                    grant.GetText("principalDisplayName") ?? principalID
                )
            );
            builder.AddEdge(
                new CloudEdge(principalID, permissionNodeID, EdgeKinds.GraphPermission, "granted").With(
                    SettingNames.CreatedOn,
                    grant.GetText("createdDateTime")
                )
            );
        }
    }

    private async Task CollectDirectoryRolesAsync(
        SnapshotBuilder builder,
        CancellationToken cancellationToken
    )
    {
        AreaScan rolesScan = new(ScanAreas.DirectoryRoles);
        // Reading these fails for good in a tenant without the licence for eligible roles.
        AreaScan eligibleScan = new(ScanAreas.EligibleDirectoryRoles);
        bool hasDefinitions = await rolesScan.TryReadAsync(async () =>
        {
            List<JsonElement> definitions = await _reader.ListGraphAsync(
                "/v1.0/roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn,rolePermissions",
                cancellationToken
            );
            RequireAny(definitions, "Entra role definitions");
            definitions.ForEach(definition => builder.AddNode(MapDirectoryRole(definition)));
        });
        if (hasDefinitions)
        {
            await rolesScan.TryReadAsync(async () =>
            {
                List<JsonElement> assignments = await _reader.ListGraphAsync(
                    "/v1.0/roleManagement/directory/roleAssignments",
                    cancellationToken
                );
                RequireAny(assignments, "Entra role assignments");
                AddDirectoryAssignments(builder, assignments, CloudEdge.ActiveState);
            });
            await eligibleScan.TryReadAsync(async () =>
                AddDirectoryAssignments(
                    builder,
                    await _reader.ListGraphAsync(
                        "/v1.0/roleManagement/directory/roleEligibilityScheduleInstances",
                        cancellationToken
                    ),
                    CloudEdge.EligibleState
                )
            );
            await rolesScan.TryReadAsync(() => AddScopedGroupsAsync(builder, cancellationToken));
            HashSet<string> heldRoles = builder
                .GetEdges()
                .Where(edge => edge.Kind == EdgeKinds.DirectoryRole)
                .Select(edge => edge.To)
                .ToHashSet();
            builder
                .GetNodes(NodeTypes.DirectoryRole)
                .Where(directoryRole => !heldRoles.Contains(directoryRole.ID))
                .ToList()
                .ForEach(directoryRole => builder.RemoveNode(directoryRole.ID));
        }
        else
        {
            eligibleScan.AddNote("The Entra role definitions could not be read.");
        }
        builder.AddCoverage(rolesScan.GetCoverage());
        builder.AddCoverage(eligibleScan.GetCoverage());
    }

    private static CloudNode MapDirectoryRole(JsonElement definition)
    {
        CloudNode directoryRole = new(
            CloudIDs.ForDirectoryRole(definition.GetText("id")!),
            NodeTypes.DirectoryRole,
            definition.GetText("displayName") ?? "Unknown role"
        );
        if (definition.GetText("isBuiltIn") != "false")
        {
            return directoryRole.With(SettingNames.CustomRole, "false");
        }
        List<string> allowedActions = definition
            .GetItems("rolePermissions")
            .SelectMany(permission => permission.GetTexts("allowedResourceActions"))
            .Select(action => action.ToLowerInvariant())
            .Distinct()
            .ToList();
        return directoryRole
            .With(SettingNames.CustomRole, "true")
            .WithList(SettingNames.Actions, allowedActions);
    }

    /// A role can be limited to an app by the ID of its registration or of its service principal.
    private string? FindScopedApp(SnapshotBuilder builder, string directoryScope)
    {
        string scopeID = directoryScope.Trim('/').ToLowerInvariant();
        string nodeID = _nodeIDsByApplicationID.GetValueOrDefault(scopeID) ?? CloudIDs.ForEntra(scopeID);
        return builder.FindNode(nodeID)?.Type is NodeTypes.App or NodeTypes.ManagedIdentity
            ? nodeID
            : null;
    }

    /// A role can also be limited to one group. Entra has to say whether an ID belongs to one.
    private async Task AddScopedGroupsAsync(
        SnapshotBuilder builder,
        CancellationToken cancellationToken
    )
    {
        List<CloudNode> limitedRoles = builder
            .GetNodes(NodeTypes.DirectoryRole)
            .Where(role =>
                role.GetSetting(SettingNames.DirectoryScope) != null
                && role.GetSetting(SettingNames.ScopedApp) == null
                && !GetScopeID(role).Contains('/')
            )
            .ToList();
        if (limitedRoles.Count == 0)
        {
            return;
        }
        List<JsonElement> scopes = await _reader.GetDirectoryObjectsAsync(
            limitedRoles.Select(GetScopeID).Distinct().ToList(),
            cancellationToken
        );
        foreach (JsonElement scope in scopes)
        {
            CloudNode group = MapDirectoryObject(CloudIDs.ForEntra(scope.GetText("id")!), scope);
            if (group.Type != NodeTypes.Group)
            {
                continue;
            }
            builder.AddNode(group);
            limitedRoles
                .Where(role => CloudIDs.ForEntra(GetScopeID(role)) == group.ID)
                .ToList()
                .ForEach(role => role.With(SettingNames.ScopedGroup, group.ID));
        }
    }

    private static string GetScopeID(CloudNode limitedRole)
    {
        return limitedRole.GetSetting(SettingNames.DirectoryScope)!.Trim('/');
    }

    private void AddDirectoryAssignments(
        SnapshotBuilder builder,
        List<JsonElement> assignments,
        string assignmentState
    )
    {
        foreach (JsonElement assignment in assignments)
        {
            string principalID = CloudIDs.ForEntra(assignment.GetText("principalId")!);
            string roleID = CloudIDs.ForDirectoryRole(assignment.GetText("roleDefinitionId")!);
            CloudNode? directoryRole = builder.FindNode(roleID);
            string roleName = directoryRole?.Name ?? "Unknown role";
            string scope =
                assignment.GetText("directoryScopeId") ?? assignment.GetText("appScopeId") ?? "/";
            if (scope != "/")
            {
                // Holding a role over one app or unit is far weaker than holding it over the tenant.
                // Each scope is a role of its own, so that a second one is seen as new access.
                roleID = CloudIDs.ForLimitedDirectoryRole(roleID, scope);
                roleName += ", limited scope";
                builder.AddNodeIfMissing(
                    new CloudNode(roleID, NodeTypes.DirectoryRole, roleName)
                        .With(SettingNames.DirectoryScope, scope)
                        .With(SettingNames.ScopedApp, FindScopedApp(builder, scope))
                        .With(
                            SettingNames.CustomRole,
                            directoryRole?.GetSetting(SettingNames.CustomRole)
                        )
                        .WithList(
                            SettingNames.Actions,
                            directoryRole?.GetList(SettingNames.Actions) ?? []
                        )
                );
            }
            builder.AddNodeIfMissing(
                new CloudNode(principalID, NodeTypes.UnknownPrincipal, principalID.Split(':').Last())
            );
            builder.AddEdge(
                new CloudEdge(
                    principalID,
                    roleID,
                    EdgeKinds.DirectoryRole,
                    roleName,
                    assignmentState,
                    null
                )
            );
        }
    }

    private async Task AddGroupMembersAsync(
        SnapshotBuilder builder,
        AreaScan principalsScan,
        CancellationToken cancellationToken
    )
    {
        // Only groups that hold access matter, plus every group nested inside them.
        HashSet<string> seenGroups = [];
        await ResolveUnknownPrincipalsAsync(builder, principalsScan, cancellationToken);
        List<CloudNode> groups = FindUnreadGroups(builder, seenGroups);
        while (groups.Count > 0)
        {
            groups.ForEach(group => seenGroups.Add(group.ID));
            await principalsScan.ReadEachAsync(
                groups,
                group => AddMembersAndOwnersAsync(builder, group.ID, cancellationToken)
            );
            groups = FindUnreadGroups(builder, seenGroups);
        }
    }

    /// Reading hidden members takes one more permission, Member.Read.Hidden. Microsoft doesn't say what
    /// comes back without it, so an empty answer could mean that someone is in there.
    private static Task ReportHiddenMembersAsync(SnapshotBuilder builder, AreaScan principalsScan)
    {
        HashSet<string> groupsWithMembers = builder
            .GetEdges()
            .Where(edge => edge.Kind == EdgeKinds.Member)
            .Select(edge => edge.To)
            .ToHashSet();
        List<CloudNode> doubtfulGroups = builder
            .GetNodes(NodeTypes.Group)
            .Where(group =>
                group.IsSettingTrue(SettingNames.HiddenMembers) && !groupsWithMembers.Contains(group.ID)
            )
            .ToList();
        return principalsScan.ReadEachAsync(
            doubtfulGroups,
            group =>
                throw new AzureReadException(
                    HttpStatusCode.Forbidden,
                    "A group hides its members, and Microsoft Graph returned none. Reading them needs Member.Read.Hidden"
                )
        );
    }

    private static List<CloudNode> FindUnreadGroups(SnapshotBuilder builder, HashSet<string> seenGroups)
    {
        return builder
            .GetNodes(NodeTypes.Group)
            .Where(group =>
                group.GetSetting(SettingNames.State) != ForeignState && !seenGroups.Contains(group.ID)
            )
            .ToList();
    }

    private async Task AddMembersAndOwnersAsync(
        SnapshotBuilder builder,
        string groupNodeID,
        CancellationToken cancellationToken
    )
    {
        string groupID = groupNodeID.Split(':').Last();
        // Version 1.0 leaves out apps that are members or owners of a group, without saying so.
        List<JsonElement> members = await _reader.ListGraphAsync(
            $"/beta/groups/{groupID}/members?$select=id,displayName&$top=999",
            cancellationToken
        );
        members.ForEach(member =>
            AddPrincipalEdge(builder, member, groupNodeID, EdgeKinds.Member, "member of")
        );
        List<JsonElement> owners = await _reader.ListGraphAsync(
            $"/beta/groups/{groupID}/owners?$select=id,displayName",
            cancellationToken
        );
        owners.ForEach(owner =>
            AddPrincipalEdge(builder, owner, groupNodeID, EdgeKinds.Owner, "owner of")
        );
    }

    private static void AddPrincipalEdge(
        SnapshotBuilder builder,
        JsonElement principal,
        string targetID,
        string edgeKind,
        string label
    )
    {
        string principalType = principal.GetText("@odata.type") switch
        {
            "#microsoft.graph.user" => NodeTypes.User,
            "#microsoft.graph.group" => NodeTypes.Group,
            "#microsoft.graph.servicePrincipal" => NodeTypes.App,
            _ => NodeTypes.UnknownPrincipal,
        };
        string principalID = CloudIDs.ForEntra(principal.GetText("id")!);
        builder.AddNodeIfMissing(
            new CloudNode(
                principalID,
                principalType,
                principal.GetText("displayName") ?? principalID.Split(':').Last()
            )
        );
        builder.AddEdge(new CloudEdge(principalID, targetID, edgeKind, label));
    }

    private Task ResolveUnknownPrincipalsAsync(
        SnapshotBuilder builder,
        AreaScan principalsScan,
        CancellationToken cancellationToken
    )
    {
        return principalsScan.TryReadAsync(() => ResolvePrincipalsAsync(builder, cancellationToken));
    }

    private async Task ResolvePrincipalsAsync(
        SnapshotBuilder builder,
        CancellationToken cancellationToken
    )
    {
        List<string> principalIDs = builder
            .GetEdges()
            .SelectMany(edge => new List<string> { edge.From, edge.To })
            .Where(nodeID => nodeID.StartsWith("entra:"))
            .Distinct()
            .Where(nodeID => !IsResolved(builder.FindNode(nodeID)))
            .Select(nodeID => nodeID.Split(':').Last())
            .ToList();
        List<JsonElement> directoryObjects = await _reader.GetDirectoryObjectsAsync(
            principalIDs,
            cancellationToken
        );
        HashSet<string> foundIDs = [];
        foreach (JsonElement directoryObject in directoryObjects)
        {
            string nodeID = CloudIDs.ForEntra(directoryObject.GetText("id")!);
            foundIDs.Add(nodeID);
            builder.AddNode(MapDirectoryObject(nodeID, directoryObject));
        }
        foreach (string missingID in principalIDs.Select(CloudIDs.ForEntra).Where(id => !foundIDs.Contains(id)))
        {
            // Entra no longer knows this ID, so the access was left behind by a deleted identity.
            builder.AddNode(
                new CloudNode(missingID, NodeTypes.UnknownPrincipal, "Deleted identity").With(
                    SettingNames.State,
                    DeletedState
                )
            );
        }
    }

    public static bool IsResolved(CloudNode? node)
    {
        return node != null
            && (
                node.GetSetting(SettingNames.AppID) != null
                || node.GetSetting(SettingNames.Enabled) != null
                || node.GetSetting(SettingNames.State) != null
            );
    }

    private static CloudNode MapDirectoryObject(string nodeID, JsonElement directoryObject)
    {
        string displayName = directoryObject.GetText("displayName") ?? nodeID.Split(':').Last();
        switch (directoryObject.GetText("@odata.type"))
        {
            case "#microsoft.graph.user":
                return new CloudNode(
                    nodeID,
                    NodeTypes.User,
                    directoryObject.GetText("userPrincipalName") ?? displayName
                )
                    .With(SettingNames.UserType, directoryObject.GetText("userType") ?? "Member")
                    .With(
                        SettingNames.Enabled,
                        directoryObject.GetText("accountEnabled") ?? "unknown"
                    );
            case "#microsoft.graph.group":
                return new CloudNode(nodeID, NodeTypes.Group, displayName)
                    .With(SettingNames.State, "found")
                    .With(
                        SettingNames.RoleAssignable,
                        directoryObject.GetText("isAssignableToRole") == "true" ? "true" : "false"
                    )
                    .With(
                        SettingNames.HiddenMembers,
                        directoryObject.GetText("visibility") == "HiddenMembership" ? "true" : null
                    );
            default:
                bool isManagedIdentity =
                    directoryObject.GetText("servicePrincipalType") == "ManagedIdentity";
                return new CloudNode(
                    nodeID,
                    isManagedIdentity ? NodeTypes.ManagedIdentity : NodeTypes.App,
                    displayName
                )
                    .With(SettingNames.AppID, directoryObject.GetText("appId"))
                    .With(SettingNames.State, "found");
        }
    }

    private async Task CollectConditionalAccessAsync(
        SnapshotBuilder builder,
        CancellationToken cancellationToken
    )
    {
        AreaScan accessScan = new(ScanAreas.ConditionalAccess);
        await accessScan.TryReadAsync(async () =>
        {
            List<JsonElement> policies = await _reader.ListGraphAsync(
                "/v1.0/identity/conditionalAccess/policies?$select=id,displayName,state,conditions,grantControls,sessionControls",
                cancellationToken
            );
            policies.ForEach(policy => builder.AddNode(ConditionalAccessMapper.Map(policy)));
        });
        builder.AddCoverage(accessScan.GetCoverage());
    }

    private void RemoveUnusedApps(SnapshotBuilder builder)
    {
        // A tenant holds hundreds of Microsoft's own apps. Keep only those that were given something.
        HashSet<string> connectedIDs = builder
            .GetEdges()
            .SelectMany(edge => new List<string> { edge.From, edge.To })
            .ToHashSet();
        connectedIDs.UnionWith(
            builder
                .GetNodes(NodeTypes.DirectoryRole)
                .Select(directoryRole => directoryRole.GetSetting(SettingNames.ScopedApp) ?? "")
        );
        AddOwnersOfKeptApps(builder, connectedIDs);
        builder
            .GetNodes(NodeTypes.App)
            .Where(app => IsUnused(app, connectedIDs))
            .ToList()
            .ForEach(app => builder.RemoveNode(app.ID));
    }

    private static bool IsUnused(CloudNode app, HashSet<string> connectedIDs)
    {
        return app.IsSettingTrue(SettingNames.ForeignApp) && !connectedIDs.Contains(app.ID);
    }

    /// An app that owns a kept app can take it over, so it is kept as well, and so are its own owners.
    private void AddOwnersOfKeptApps(SnapshotBuilder builder, HashSet<string> connectedIDs)
    {
        Queue<string> keptApps = new(
            _ownersByApp.Keys.Where(appID =>
                builder.FindNode(appID) is { } app && !IsUnused(app, connectedIDs)
            )
        );
        while (keptApps.TryDequeue(out string? keptAppID))
        {
            foreach (JsonElement owner in _ownersByApp[keptAppID])
            {
                string ownerID = CloudIDs.ForEntra(owner.GetText("id")!);
                if (connectedIDs.Add(ownerID) && _ownersByApp.ContainsKey(ownerID))
                {
                    keptApps.Enqueue(ownerID);
                }
            }
        }
    }
}
