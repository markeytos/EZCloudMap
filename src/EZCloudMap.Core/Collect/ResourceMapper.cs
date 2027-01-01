using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Turns one Resource Graph row into a node. Only the settings named here are kept, because
/// people put secrets in tags and free text fields.
public static class ResourceMapper
{
    public const string NetworkInterfacesList = "networkInterfaces";
    public const string PublicIPsList = "publicIPs";
    public const string AppliesToList = "appliesTo";

    public static CloudNode MapResource(JsonElement row)
    {
        string resourceID = CloudIDs.ForAzure(row.GetText("id")!);
        string resourceType = row.GetText("type")!.ToLowerInvariant();
        CloudNode node = new CloudNode(
            resourceID,
            NodeTypes.Resource,
            row.GetText("name") ?? resourceID,
            CloudIDs.GetContainer(resourceID)
        )
            .With(SettingNames.ResourceType, resourceType)
            .With(SettingNames.Location, row.GetText("location"))
            .With(SettingNames.Kind, row.GetText("kind"))
            .With(SettingNames.PublicNetworkAccess, row.GetText("properties.publicNetworkAccess"))
            .With(SettingNames.LocalAuthDisabled, row.GetText("properties.disableLocalAuth"))
            .With(
                SettingNames.MinimumTls,
                row.GetText("properties.minimumTlsVersion")
                    ?? row.GetText("properties.minTlsVersion")
                    ?? row.GetText("properties.minimalTlsVersion")
            )
            .With(
                SettingNames.DefaultAction,
                row.GetText("properties.networkAcls.defaultAction")
                    ?? row.GetText("properties.networkRuleSet.defaultAction")
            );
        AddTypeSettings(node, resourceType, row);
        return node;
    }

    public static List<CloudEdge> MapEdges(JsonElement row)
    {
        string resourceID = CloudIDs.ForAzure(row.GetText("id")!);
        List<CloudEdge> edges = GetIdentityIDs(row)
            .Select(identityID => new CloudEdge(
                resourceID,
                identityID,
                EdgeKinds.RunsAs,
                "runs as"
            ))
            .ToList();
        switch (row.GetText("type")!.ToLowerInvariant())
        {
            case ResourceTypes.VirtualNetwork:
                edges.AddRange(MapPeerings(resourceID, row));
                break;
            case ResourceTypes.PrivateEndpoint:
                edges.AddRange(MapPrivateLinks(resourceID, row));
                break;
            case ResourceTypes.PrivateDnsLink:
                string? networkID = row.GetText("properties.virtualNetwork.id");
                string? zoneID = CloudIDs.GetContainer(resourceID);
                if (networkID != null && zoneID != null)
                {
                    edges.Add(
                        new CloudEdge(zoneID, CloudIDs.ForAzure(networkID), EdgeKinds.DnsLink, "linked to")
                    );
                }
                break;
            case ResourceTypes.KeyVault:
                edges.AddRange(MapAccessPolicies(resourceID, row));
                break;
            case ResourceTypes.Kubernetes:
                // Its nodes carry this identity, so whoever controls the cluster can use it.
                string? nodeIdentityID = row.GetText("properties.identityProfile.kubeletidentity.objectId");
                if (!string.IsNullOrEmpty(nodeIdentityID))
                {
                    edges.Add(
                        new CloudEdge(
                            resourceID,
                            CloudIDs.ForEntra(nodeIdentityID),
                            EdgeKinds.RunsAs,
                            "runs as"
                        )
                    );
                }
                break;
            case ResourceTypes.ManagedIdentity:
                string? principalID = row.GetText("properties.principalId");
                if (!string.IsNullOrEmpty(principalID))
                {
                    // Whoever controls the resource can sign in as the identity, as with a machine.
                    edges.Add(
                        new CloudEdge(
                            resourceID,
                            CloudIDs.ForEntra(principalID),
                            EdgeKinds.RunsAs,
                            "runs as"
                        )
                    );
                }
                break;
        }
        return edges;
    }

    private static void AddTypeSettings(CloudNode node, string resourceType, JsonElement row)
    {
        switch (resourceType)
        {
            case ResourceTypes.VirtualMachine:
                node.WithList(
                    NetworkInterfacesList,
                    GetAzureIDs(row.GetItems("properties.networkProfile.networkInterfaces"))
                );
                break;
            case ResourceTypes.ScaleSet:
                AddScaleSetNetwork(node, row);
                break;
            case ResourceTypes.NetworkInterface:
                List<JsonElement> addresses = row.GetItems("properties.ipConfigurations");
                node.WithList(
                    PublicIPsList,
                    GetIDsAt(addresses, "properties.publicIPAddress.id")
                );
                node.WithList(
                    NetworkExposureFinder.PrivateIPsList,
                    GetTextsAt(addresses, "properties.privateIPAddress")
                );
                node.WithList(
                    NetworkExposureFinder.SecurityGroupsList,
                    GetLinkedIDs(addresses, "properties.applicationSecurityGroups")
                );
                node.WithList(NetworkExposureFinder.LoadBalancersList, GetLoadBalancerIDs(addresses));
                node.With(
                    SettingNames.SubnetID,
                    GetIDsAt(addresses, "properties.subnet.id").FirstOrDefault()
                );
                node.With(
                    SettingNames.NetworkSecurityGroup,
                    ToAzureID(row.GetText("properties.networkSecurityGroup.id"))
                );
                break;
            case ResourceTypes.PublicIPAddress:
                node.With(SettingNames.PublicIPAddress, row.GetText("properties.ipAddress"));
                node.With(SettingNames.Tier, row.GetText("sku.name"));
                break;
            case ResourceTypes.LoadBalancer:
                node.With(SettingNames.Tier, row.GetText("sku.name"));
                break;
            case ResourceTypes.NetworkSecurityGroup:
                node.WithList(
                    SettingNames.InboundRules,
                    row.GetItems("properties.securityRules")
                        .Where(rule => IsText(rule, "properties.direction", "Inbound"))
                        .Where(rule => !InboundRule.IsDenyThatCanBeAvoided(rule))
                        .Select(InboundRule.FromJson)
                        .Select(rule => rule.ToText())
                        .ToList()
                );
                node.WithList(AppliesToList, GetAzureIDs(row.GetItems("properties.subnets")));
                break;
            case ResourceTypes.VirtualNetwork:
                List<JsonElement> subnets = row.GetItems("properties.subnets");
                node.WithList(
                    SettingNames.Subnets,
                    subnets.Select(subnet => subnet.GetText("name") ?? "").ToList()
                );
                node.WithList(
                    SettingNames.SubnetsWithoutRules,
                    subnets.Where(NeedsNetworkRules).Select(subnet => subnet.GetText("name")!).ToList()
                );
                break;
            case ResourceTypes.KeyVault:
                node.With(
                    SettingNames.RbacAuthorization,
                    row.GetText("properties.enableRbacAuthorization") ?? "false"
                );
                node.With(
                    SettingNames.PurgeProtection,
                    row.GetText("properties.enablePurgeProtection") ?? "false"
                );
                // Azure leaves the setting out when nobody ever chose it, which means off.
                bool hasProperties = row.Find("properties")?.ValueKind == JsonValueKind.Object;
                node.With(
                    SettingNames.TemplateDeployment,
                    hasProperties
                        ? row.GetText("properties.enabledForTemplateDeployment") ?? "false"
                        : null
                );
                node.WithList(
                    SettingNames.AllowedIPRanges,
                    GetTextsAt(row.GetItems("properties.networkAcls.ipRules"), "value")
                );
                break;
            case ResourceTypes.StorageAccount:
                // Azure leaves these out when they were never set, and the default allows both.
                node.With(
                    SettingNames.AnonymousAccess,
                    row.GetText("properties.allowBlobPublicAccess") ?? "true"
                );
                node.With(
                    SettingNames.SharedKeyAccess,
                    row.GetText("properties.allowSharedKeyAccess") ?? "true"
                );
                node.WithList(
                    SettingNames.AllowedIPRanges,
                    GetTextsAt(row.GetItems("properties.networkAcls.ipRules"), "value")
                );
                break;
            case ResourceTypes.SqlServer:
                node.With(
                    SettingNames.EntraOnlySignIn,
                    row.GetText("properties.administrators.azureADOnlyAuthentication") ?? "false"
                );
                break;
            case ResourceTypes.CosmosDB:
                node.WithList(
                    SettingNames.AllowedIPRanges,
                    GetTextsAt(row.GetItems("properties.ipRules"), "ipAddressOrRange")
                );
                node.With(
                    SettingNames.DefaultAction,
                    row.GetItems("properties.ipRules").Count > 0
                    || IsText(row, "properties.isVirtualNetworkFilterEnabled", "true")
                        ? "Deny"
                        : "Allow"
                );
                break;
            case ResourceTypes.Kubernetes:
                node.With(
                    SettingNames.PrivateCluster,
                    row.GetText("properties.apiServerAccessProfile.enablePrivateCluster") ?? "false"
                );
                node.With(
                    SettingNames.LocalAuthDisabled,
                    row.GetText("properties.disableLocalAccounts") ?? "false"
                );
                // Without Entra sign-in, every user of the cluster gets the same admin credential.
                bool hasEntraSignIn =
                    row.Find("properties.aadProfile")?.ValueKind == JsonValueKind.Object;
                node.With(SettingNames.EntraSignIn, hasEntraSignIn ? "true" : "false");
                // “msi” means that the cluster uses a managed identity instead of an app.
                string? clusterAppID = row.GetText("properties.servicePrincipalProfile.clientId");
                node.With(SettingNames.AppID, clusterAppID == "msi" ? null : clusterAppID);
                node.WithList(
                    SettingNames.AllowedIPRanges,
                    row.GetTexts("properties.apiServerAccessProfile.authorizedIPRanges")
                );
                break;
            case ResourceTypes.ContainerRegistry:
                node.With(SettingNames.AdminUser, row.GetText("properties.adminUserEnabled"));
                node.WithList(
                    SettingNames.AllowedIPRanges,
                    GetTextsAt(row.GetItems("properties.networkRuleSet.ipRules"), "value")
                );
                break;
            case ResourceTypes.LogWorkspace:
                node.With(SettingNames.WorkspaceID, row.GetText("properties.customerId"));
                break;
            case ResourceTypes.Solution:
                node.With(
                    SettingNames.WorkspaceID,
                    ToAzureID(row.GetText("properties.workspaceResourceId"))
                );
                break;
            case ResourceTypes.Redis:
                node.With(
                    SettingNames.LocalAuthDisabled,
                    row.GetText("properties.disableAccessKeyAuthentication")
                );
                break;
            case ResourceTypes.PostgreSql:
            case ResourceTypes.MySql:
                node.With(
                    SettingNames.PublicNetworkAccess,
                    row.GetText("properties.network.publicNetworkAccess")
                );
                break;
        }
    }

    /// Azure doesn't list the interfaces of a uniform scale set, only the plan they are all made from.
    private static void AddScaleSetNetwork(CloudNode node, JsonElement row)
    {
        // The machines of a flexible set are resources of their own, with interfaces of their own.
        if (IsText(row, "properties.orchestrationMode", "Flexible"))
        {
            return;
        }
        List<JsonElement> interfacePlans = row.GetItems(
            "properties.virtualMachineProfile.networkProfile.networkInterfaceConfigurations"
        );
        if (interfacePlans.Count != 1)
        {
            // One node can't hold several interfaces, so these IDs lead nowhere and count as not read.
            node.WithList(
                NetworkInterfacesList,
                interfacePlans
                    .Select(plan => $"{node.ID}/networkinterfaceconfigurations/{plan.GetText("name")}")
                    .DefaultIfEmpty($"{node.ID}/networkinterfaceconfigurations/unknown")
                    .Select(CloudIDs.ForAzure)
                    .ToList()
            );
            return;
        }
        JsonElement interfacePlan = interfacePlans[0];
        List<JsonElement> addresses = interfacePlan.GetItems("properties.ipConfigurations");
        node.WithList(NetworkInterfacesList, [node.ID]);
        node.WithList(
            PublicIPsList,
            GetTextsAt(addresses, "properties.publicIPAddressConfiguration.name")
                .Select(name => CloudIDs.ForAzure($"{node.ID}/publicipaddressconfigurations/{name}"))
                .ToList()
        );
        node.WithList(
            NetworkExposureFinder.SecurityGroupsList,
            GetLinkedIDs(addresses, "properties.applicationSecurityGroups")
        );
        node.WithList(NetworkExposureFinder.LoadBalancersList, GetLoadBalancerIDs(addresses));
        node.With(SettingNames.SubnetID, GetIDsAt(addresses, "properties.subnet.id").FirstOrDefault());
        node.With(
            SettingNames.NetworkSecurityGroup,
            ToAzureID(interfacePlan.GetText("properties.networkSecurityGroup.id"))
        );
    }

    private static List<string> GetLinkedIDs(List<JsonElement> addresses, string listPath)
    {
        return addresses
            .SelectMany(address => GetAzureIDs(address.GetItems(listPath)))
            .Distinct()
            .ToList();
    }

    private static List<string> GetLoadBalancerIDs(List<JsonElement> addresses)
    {
        // An address names pools and rules, and all of them are children of the load balancer.
        return GetLinkedIDs(addresses, "properties.loadBalancerBackendAddressPools")
            .Concat(GetLinkedIDs(addresses, "properties.loadBalancerInboundNatRules"))
            .Concat(GetLinkedIDs(addresses, "properties.loadBalancerInboundNatPools"))
            .Select(childID => CloudIDs.GetContainer(childID)!)
            .Distinct()
            .ToList();
    }

    private static bool NeedsNetworkRules(JsonElement subnet)
    {
        // These subnets are run by Azure and either can't take a network security group or don't need one.
        List<string> managedSubnets =
        [
            "gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet", "routeserversubnet",
        ];
        string? subnetName = subnet.GetText("name")?.ToLowerInvariant();
        return subnetName != null
            && !managedSubnets.Contains(subnetName)
            && subnet.GetText("properties.networkSecurityGroup.id") == null;
    }

    private static List<CloudEdge> MapPeerings(string networkID, JsonElement row)
    {
        return GetIDsAt(
                row.GetItems("properties.virtualNetworkPeerings"),
                "properties.remoteVirtualNetwork.id"
            )
            .Select(remoteID => new CloudEdge(networkID, remoteID, EdgeKinds.Peering, "connected to"))
            .ToList();
    }

    private static List<CloudEdge> MapPrivateLinks(string endpointID, JsonElement row)
    {
        string? subnetID = ToAzureID(row.GetText("properties.subnet.id"));
        string? networkID = subnetID == null ? null : CloudIDs.GetContainer(subnetID);
        List<JsonElement> connections = row.GetItems("properties.privateLinkServiceConnections")
            .Concat(row.GetItems("properties.manualPrivateLinkServiceConnections"))
            .Where(connection => !IsWaitingOrRefused(connection) && !IsForSlot(connection))
            .ToList();
        return GetIDsAt(connections, "properties.privateLinkServiceId")
            .Select(targetID => new CloudEdge(
                networkID ?? endpointID,
                targetID,
                EdgeKinds.PrivateLink,
                "private link"
            ))
            .ToList();
    }

    /// A deployment slot of a web app has its own endpoints, which say nothing about the app itself.
    private static bool IsForSlot(JsonElement connection)
    {
        List<JsonElement> groupIDs = connection.GetItems("properties.groupIds").ToList();
        return groupIDs.Count > 0
            && groupIDs.All(groupID =>
                groupID.ToString().StartsWith("sites-", StringComparison.OrdinalIgnoreCase)
            );
    }

    private static bool IsWaitingOrRefused(JsonElement connection)
    {
        string? status = connection.GetText("properties.privateLinkServiceConnectionState.status");
        return status is "Pending" or "Rejected" or "Disconnected";
    }

    private static List<CloudEdge> MapAccessPolicies(string vaultID, JsonElement row)
    {
        // Azure keeps old access policies on a vault after it moves to role-based access. They do nothing.
        if (IsText(row, "properties.enableRbacAuthorization", "true"))
        {
            return [];
        }
        List<CloudEdge> accessPolicies = [];
        foreach (JsonElement policy in row.GetItems("properties.accessPolicies"))
        {
            string? objectID = policy.GetText("objectId");
            if (string.IsNullOrEmpty(objectID))
            {
                continue;
            }
            List<string> permissions = new List<string> { "secrets", "keys", "certificates", "storage" }
                .SelectMany(kind =>
                    policy.GetTexts($"permissions.{kind}").Select(permission =>
                        $"{kind}/{permission.ToLowerInvariant()}"
                    )
                )
                .Order(StringComparer.Ordinal)
                .ToList();
            accessPolicies.Add(
                new CloudEdge(
                    CloudIDs.ForEntra(objectID),
                    vaultID,
                    EdgeKinds.AccessPolicy,
                    "access policy"
                ).With(SettingNames.Permissions, string.Join(' ', permissions))
            );
        }
        return accessPolicies;
    }

    private static List<string> GetIdentityIDs(JsonElement row)
    {
        List<string> identityIDs = [];
        string? systemIdentity = row.GetText("identity.principalId");
        if (!string.IsNullOrEmpty(systemIdentity))
        {
            identityIDs.Add(CloudIDs.ForEntra(systemIdentity));
        }
        JsonElement? userIdentities = row.Find("identity.userAssignedIdentities");
        if (userIdentities?.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty userIdentity in userIdentities.Value.EnumerateObject())
            {
                string? principalID = userIdentity.Value.GetText("principalId");
                // Some services only name the identity resource. The collector looks up the rest.
                identityIDs.Add(
                    string.IsNullOrEmpty(principalID)
                        ? CloudIDs.ForAzure(userIdentity.Name)
                        : CloudIDs.ForEntra(principalID)
                );
            }
        }
        return identityIDs.Distinct().ToList();
    }

    private static List<string> GetAzureIDs(List<JsonElement> elements)
    {
        return GetIDsAt(elements, "id");
    }

    private static List<string> GetIDsAt(List<JsonElement> elements, string path)
    {
        return GetTextsAt(elements, path).Select(CloudIDs.ForAzure).ToList();
    }

    private static List<string> GetTextsAt(List<JsonElement> elements, string path)
    {
        return elements
            .Select(element => element.GetText(path))
            .Where(text => !string.IsNullOrEmpty(text))
            .Select(text => text!)
            .ToList();
    }

    private static string? ToAzureID(string? resourceID)
    {
        return resourceID == null ? null : CloudIDs.ForAzure(resourceID);
    }

    private static bool IsText(JsonElement element, string path, string expected)
    {
        return string.Equals(element.GetText(path), expected, StringComparison.OrdinalIgnoreCase);
    }
}
