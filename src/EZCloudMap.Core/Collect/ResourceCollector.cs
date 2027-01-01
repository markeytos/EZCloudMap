using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class ResourceCollector
{
    private const string ContainersQuery =
        "resourcecontainers | project id, name, type, tenantId, "
        + "parentID = tostring(properties.details.parent.id), "
        + "displayName = tostring(properties.displayName), "
        + "ancestors = properties.managementGroupAncestorsChain "
        + "| order by id asc";

    // The web app itself also has these properties, but there Azure always leaves them empty.
    private const string WebAppRulesQuery =
        "appserviceresources | where type =~ 'microsoft.web/sites/config' "
        + "| project id, rules = properties.IpSecurityRestrictions, "
        + "defaultAction = properties.IpSecurityRestrictionsDefaultAction, "
        + "publicNetworkAccess = properties.PublicNetworkAccess "
        + "| order by id asc";

    private readonly IAzureReader _reader;
    private readonly ConcurrentBag<CloudEdge> _edgesToNamedIdentities = [];
    private readonly ConcurrentBag<JsonElement> _loadBalancers = [];

    public ResourceCollector(IAzureReader reader)
    {
        _reader = reader;
    }

    public async Task CollectAsync(SnapshotBuilder builder, CancellationToken cancellationToken)
    {
        AreaScan areaScan = new(ScanAreas.Resources);
        string detailedTypes = string.Join(", ", ResourceTypes.Detailed.Select(type => $"'{type}'"));
        string detailedQuery =
            $"resources | where type in~ ({detailedTypes}) | project id, name, type, kind, location, identity, sku, properties "
            + "| order by id asc";
        string otherQuery =
            $"resources | where type !in~ ({detailedTypes}) | project id, name, type, kind, location, identity, "
            + "properties = bag_pack('publicNetworkAccess', properties.publicNetworkAccess, "
            + "'disableLocalAuth', properties.disableLocalAuth, 'minimumTlsVersion', properties.minimumTlsVersion) "
            + "| order by id asc";

        await Task.WhenAll(
            areaScan.TryReadAsync(async () =>
                AddContainers(
                    builder,
                    await _reader.SearchResourceGraphAsync(ContainersQuery, cancellationToken)
                )
            ),
            areaScan.TryReadAsync(async () =>
                AddResources(
                    builder,
                    await _reader.SearchResourceGraphAsync(detailedQuery, cancellationToken)
                )
            ),
            areaScan.TryReadAsync(async () =>
                AddResources(
                    builder,
                    await _reader.SearchResourceGraphAsync(otherQuery, cancellationToken)
                )
            )
        );
        AddNamedIdentities(builder);
        AddLoadBalancerTargets(builder);
        FirewallCollector firewallCollector = new(_reader);
        await areaScan.ReadEachAsync(
            ResourceTypes.HasSeparateFirewall.SelectMany(builder.GetResources).ToList(),
            resource => firewallCollector.CollectAsync(resource, cancellationToken)
        );
        await AddWebAppRulesAsync(builder, areaScan, cancellationToken);
        await areaScan.ReadEachAsync(
            builder.GetResources(ResourceTypes.ManagedIdentity),
            identity => AddFederatedCredentialsAsync(builder, identity, cancellationToken)
        );
        if (builder.GetNodes(NodeTypes.Subscription).Count == 0)
        {
            areaScan.AddNote("No subscriptions are visible to this account.");
        }
        builder.AddCoverage(areaScan.GetCoverage());
    }

    private static void AddContainers(SnapshotBuilder builder, List<JsonElement> rows)
    {
        builder.AddNode(new CloudNode(CloudIDs.RootScope, NodeTypes.RootScope, "Tenant root"));
        foreach (JsonElement row in rows)
        {
            string containerID = CloudIDs.ForAzure(row.GetText("id")!);
            string containerName = row.GetText("name") ?? containerID;
            switch (row.GetText("type")!.ToLowerInvariant())
            {
                case "microsoft.management/managementgroups":
                    string? parentID = row.GetText("parentID");
                    builder.AddNode(
                        new CloudNode(
                            containerID,
                            NodeTypes.ManagementGroup,
                            row.GetText("displayName") is { Length: > 0 } displayName
                                ? displayName
                                : containerName,
                            string.IsNullOrEmpty(parentID)
                                ? CloudIDs.RootScope
                                : CloudIDs.ForAzure(parentID)
                        )
                    );
                    break;
                case "microsoft.resources/subscriptions":
                    // The chain starts with the closest management group.
                    string? managementGroupName = row.GetItems("ancestors")
                        .FirstOrDefault()
                        .GetText("name");
                    builder.AddNode(
                        new CloudNode(
                            containerID,
                            NodeTypes.Subscription,
                            containerName,
                            managementGroupName == null
                                ? CloudIDs.RootScope
                                : CloudIDs.ForManagementGroup(managementGroupName)
                        )
                    );
                    break;
                case "microsoft.resources/subscriptions/resourcegroups":
                    builder.AddNode(
                        new CloudNode(
                            containerID,
                            NodeTypes.ResourceGroup,
                            containerName,
                            CloudIDs.GetContainer(containerID)
                        )
                    );
                    break;
            }
        }
    }

    private void AddResources(SnapshotBuilder builder, List<JsonElement> rows)
    {
        foreach (JsonElement row in rows)
        {
            CloudNode resource = ResourceMapper.MapResource(row);
            builder.AddNode(resource);
            if (resource.IsResourceType(ResourceTypes.LoadBalancer))
            {
                _loadBalancers.Add(row);
            }
            foreach (CloudEdge edge in ResourceMapper.MapEdges(row))
            {
                bool isToNamedIdentity = edge.Kind == EdgeKinds.RunsAs && edge.To.StartsWith('/');
                if (isToNamedIdentity)
                {
                    _edgesToNamedIdentities.Add(edge);
                }
                else
                {
                    builder.AddEdge(edge);
                }
            }
        }
    }

    /// Needs every identity resource to be read first, since those know who they are in Entra.
    private void AddNamedIdentities(SnapshotBuilder builder)
    {
        HashSet<string> identityIDs = builder
            .GetResources(ResourceTypes.ManagedIdentity)
            .Select(identity => identity.ID)
            .ToHashSet();
        Dictionary<string, string> entraIDs = builder
            .GetEdges()
            .Where(edge => edge.Kind == EdgeKinds.RunsAs && identityIDs.Contains(edge.From))
            .ToDictionary(edge => edge.From, edge => edge.To);
        foreach (CloudEdge namedEdge in _edgesToNamedIdentities)
        {
            if (entraIDs.TryGetValue(namedEdge.To, out string? entraID))
            {
                builder.AddEdge(new CloudEdge(namedEdge.From, entraID, namedEdge.Kind, namedEdge.Label));
            }
        }
    }

    /// Needs every interface to be read first, since a load balancer may name its targets by address.
    private void AddLoadBalancerTargets(SnapshotBuilder builder)
    {
        LoadBalancerMapper balancerMapper = new(builder.GetResources(ResourceTypes.NetworkInterface));
        foreach (JsonElement balancer in _loadBalancers)
        {
            balancerMapper
                .MapForwarding(CloudIDs.ForAzure(balancer.GetText("id")!), balancer)
                .ForEach(builder.AddEdge);
        }
    }

    private async Task AddWebAppRulesAsync(
        SnapshotBuilder builder,
        AreaScan areaScan,
        CancellationToken cancellationToken
    )
    {
        List<CloudNode> webApps = builder.GetResources(ResourceTypes.WebApp);
        if (webApps.Count == 0)
        {
            return;
        }
        HashSet<string> privatelyLinkedIDs = builder
            .GetEdges()
            .Where(edge => edge.Kind == EdgeKinds.PrivateLink)
            .Select(edge => edge.To)
            .ToHashSet();
        // All apps wait for the same query, so when it fails only they count as unread.
        Task<Dictionary<string, JsonElement>> configurationsRead = ReadWebAppConfigurationsAsync(
            cancellationToken
        );
        await areaScan.ReadEachAsync(
            webApps,
            async webApp =>
            {
                Dictionary<string, JsonElement> configurationByApp = await configurationsRead;
                if (!configurationByApp.TryGetValue(webApp.ID, out JsonElement configuration))
                {
                    throw new AzureReadException(
                        HttpStatusCode.NoContent,
                        "Azure returned no access restrictions for a web app"
                    );
                }
                FirewallCollector.ReadWebAppRules(
                    webApp,
                    configuration,
                    privatelyLinkedIDs.Contains(webApp.ID)
                );
            }
        );
    }

    private async Task<Dictionary<string, JsonElement>> ReadWebAppConfigurationsAsync(
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> configurations = await _reader.SearchResourceGraphAsync(
            WebAppRulesQuery,
            cancellationToken
        );
        return configurations
            .GroupBy(configuration =>
                CloudIDs.GetContainer(CloudIDs.ForAzure(configuration.GetText("id")!))!
            )
            .ToDictionary(sameApp => sameApp.Key, sameApp => sameApp.First());
    }

    private async Task AddFederatedCredentialsAsync(
        SnapshotBuilder builder,
        CloudNode identity,
        CancellationToken cancellationToken
    )
    {
        string? entraIdentityID = builder
            .GetEdges()
            .Find(edge => edge.From == identity.ID && edge.Kind == EdgeKinds.RunsAs)
            ?.To;
        if (entraIdentityID == null)
        {
            return;
        }
        List<JsonElement> federatedCredentials = await _reader.ListResourceManagerAsync(
            $"{identity.ID}/federatedIdentityCredentials?api-version=2023-01-31",
            cancellationToken
        );
        foreach (JsonElement federatedCredential in federatedCredentials)
        {
            string credentialName = federatedCredential.GetText("name")!;
            CloudNode credential = FederatedCredentialMapper.Map(
                CloudIDs.ForCredential(entraIdentityID.Split(':').Last(), credentialName),
                credentialName,
                federatedCredential.Find("properties") ?? federatedCredential,
                identity.ID
            );
            builder.AddNode(credential);
            builder.AddEdge(
                new CloudEdge(credential.ID, entraIdentityID, EdgeKinds.Credential, "signs in")
            );
        }
    }
}
