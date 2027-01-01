namespace EZCloudMap.Core.Collect;

public static class ResourceTypes
{
    public const string VirtualMachine = "microsoft.compute/virtualmachines";
    public const string ScaleSet = "microsoft.compute/virtualmachinescalesets";
    public const string NetworkInterface = "microsoft.network/networkinterfaces";
    public const string LoadBalancer = "microsoft.network/loadbalancers";
    public const string PublicIPAddress = "microsoft.network/publicipaddresses";
    public const string NetworkSecurityGroup = "microsoft.network/networksecuritygroups";
    public const string VirtualNetwork = "microsoft.network/virtualnetworks";
    public const string PrivateEndpoint = "microsoft.network/privateendpoints";
    public const string PrivateDnsZone = "microsoft.network/privatednszones";
    public const string PrivateDnsLink = "microsoft.network/privatednszones/virtualnetworklinks";
    public const string KeyVault = "microsoft.keyvault/vaults";
    public const string StorageAccount = "microsoft.storage/storageaccounts";
    public const string SqlServer = "microsoft.sql/servers";
    public const string CosmosDB = "microsoft.documentdb/databaseaccounts";
    public const string Kubernetes = "microsoft.containerservice/managedclusters";
    public const string ContainerRegistry = "microsoft.containerregistry/registries";
    public const string WebApp = "microsoft.web/sites";
    public const string LogWorkspace = "microsoft.operationalinsights/workspaces";
    public const string Solution = "microsoft.operationsmanagement/solutions";
    public const string PostgreSql = "microsoft.dbforpostgresql/flexibleservers";
    public const string MySql = "microsoft.dbformysql/flexibleservers";
    public const string ServiceBus = "microsoft.servicebus/namespaces";
    public const string EventHub = "microsoft.eventhub/namespaces";
    public const string Redis = "microsoft.cache/redis";
    public const string ManagedIdentity = "microsoft.managedidentity/userassignedidentities";

    // Types whose settings we read. Everything else is stored by name and type only.
    public static readonly List<string> Detailed =
    [
        VirtualMachine, NetworkInterface, PublicIPAddress, NetworkSecurityGroup, VirtualNetwork,
        PrivateEndpoint, PrivateDnsZone, PrivateDnsLink, KeyVault, StorageAccount, SqlServer,
        CosmosDB, Kubernetes, ContainerRegistry, WebApp, LogWorkspace, Solution, PostgreSql,
        MySql, ServiceBus, EventHub, Redis, ManagedIdentity, LoadBalancer, ScaleSet,
    ];

    // What reaches these is decided by other resources, such as network rules and load balancers.
    public static readonly List<string> Machines = [VirtualMachine, ScaleSet];

    // Types whose firewall is not part of the resource itself, so it needs a read of its own.
    public static readonly List<string> HasSeparateFirewall =
    [
        SqlServer, PostgreSql, MySql, Redis, ServiceBus, EventHub,
    ];

    // The scanner fills in the default action of these once it has read their network rules, so a
    // missing default action means the rules are unknown. Those of web apps come from one list.
    public static readonly List<string> HasSeparateRules = [.. HasSeparateFirewall, WebApp];

    // Types that hold data someone would want to steal.
    public static readonly List<string> Sensitive =
    [
        KeyVault, StorageAccount, SqlServer, CosmosDB, PostgreSql, MySql, ContainerRegistry,
        Kubernetes, ServiceBus, EventHub, Redis,
    ];

    // Types whose own access log matters, so a missing diagnostic setting is a blind spot.
    public static readonly List<string> NeedsAccessLog = [KeyVault, Kubernetes, CosmosDB];

    public static string GetFriendlyName(string? resourceType)
    {
        switch (resourceType)
        {
            case VirtualMachine: return "Virtual machine";
            case ScaleSet: return "Scale set";
            case KeyVault: return "Key Vault";
            case StorageAccount: return "Storage";
            case SqlServer: return "SQL server";
            case CosmosDB: return "Cosmos DB";
            case Kubernetes: return "Kubernetes";
            case ContainerRegistry: return "Container registry";
            case WebApp: return "Web or function app";
            case PostgreSql: return "PostgreSQL";
            case MySql: return "MySQL";
            case ServiceBus: return "Service Bus";
            case EventHub: return "Event Hubs";
            case Redis: return "Redis";
            case ManagedIdentity: return "Managed identity";
            case VirtualNetwork: return "Virtual network";
            case LoadBalancer: return "Load balancer";
            case NetworkSecurityGroup: return "Network rules";
            case LogWorkspace: return "Log workspace";
            case null: return "Resource";
            default: return resourceType.Split('/').Last();
        }
    }
}
