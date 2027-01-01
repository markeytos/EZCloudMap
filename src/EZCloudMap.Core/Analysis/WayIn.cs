using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

/// One Azure permission that gives more than a look at a resource's settings.
public class WayIn
{
    public string ResourceType { get; }
    public string Action { get; }
    public bool IsDataAction { get; }
    public AccessLevel Level { get; }
    public string Description { get; }

    // The way is shut when the resource has this setting with this value.
    public string? ClosingSetting { get; }
    public bool ClosingValue { get; }

    // Also works when the role is given on a part of the resource only.
    public bool WorksInside { get; }

    private WayIn(
        string resourceType,
        string action,
        bool isDataAction,
        AccessLevel level,
        string description,
        string? closingSetting,
        bool closingValue,
        bool worksInside
    )
    {
        ResourceType = resourceType;
        Action = action;
        IsDataAction = isDataAction;
        Level = level;
        Description = description;
        ClosingSetting = closingSetting;
        ClosingValue = closingValue;
        WorksInside = worksInside;
    }

    public bool IsOpenOn(CloudNode resource)
    {
        if (ClosingSetting == null)
        {
            return true;
        }
        return ClosingValue
            ? !resource.IsSettingTrue(ClosingSetting)
            : !resource.IsSettingFalse(ClosingSetting);
    }

    public const string DeployFromVault = ResourceTypes.KeyVault + "/deploy/action";

    private const string ManagedIdentity = "microsoft.managedidentity/userassignedidentities";
    private const string ArcMachine = "microsoft.hybridcompute/machines";

    // Whoever may change one of these decides what it runs, and so what its identity does.
    private static readonly List<string> CodeRunningTypes =
    [
        ResourceTypes.ScaleSet, "microsoft.web/sites/slots", "microsoft.app/containerapps", "microsoft.app/jobs",
        "microsoft.containerinstance/containergroups", "microsoft.logic/workflows",
        "microsoft.automation/automationaccounts", "microsoft.datafactory/factories",
        "microsoft.resources/deploymentscripts", "microsoft.batch/batchaccounts",
        "microsoft.machinelearningservices/workspaces", "microsoft.synapse/workspaces",
    ];

    // These use their identity only for fixed jobs, such as fetching their own encryption key.
    private static readonly List<string> PassiveTypes =
    [
        ResourceTypes.KeyVault, ResourceTypes.StorageAccount, ResourceTypes.SqlServer,
        ResourceTypes.CosmosDB, ResourceTypes.PostgreSql, ResourceTypes.MySql, ResourceTypes.ServiceBus,
        ResourceTypes.EventHub, ResourceTypes.Redis, ResourceTypes.ContainerRegistry,
        ResourceTypes.LogWorkspace, "microsoft.network/applicationgateways",
        "microsoft.compute/diskencryptionsets", "microsoft.recoveryservices/vaults",
        "microsoft.dataprotection/backupvaults", "microsoft.cognitiveservices/accounts",
        "microsoft.search/searchservices", "microsoft.appconfiguration/configurationstores",
        "microsoft.cdn/profiles",
    ];

    /// True for a type we have no rules for, so changing it might be enough to use its identity.
    public static bool IsUnknownType(string? resourceType)
    {
        return resourceType != null
            && !PassiveTypes.Contains(resourceType)
            && All.All(way => way.ResourceType != resourceType);
    }

    public static readonly List<WayIn> All =
    [
        .. ForKeyVault(),
        .. ForStorage(),
        .. ForComputing(),
        .. ForDatabases(),
        .. ForMessaging(),
    ];

    private static WayIn Manage(
        string resourceType,
        string action,
        AccessLevel level,
        string description,
        string? closingSetting = null,
        bool closingValue = true,
        bool worksInside = false
    )
    {
        return new WayIn(
            resourceType,
            action,
            false,
            level,
            description,
            closingSetting,
            closingValue,
            worksInside
        );
    }

    private static WayIn Use(string resourceType, string action, AccessLevel level, string description)
    {
        // A vault that uses access policies ignores data roles.
        bool isVault = resourceType == ResourceTypes.KeyVault;
        return new WayIn(
            resourceType,
            action,
            true,
            level,
            description,
            isVault ? SettingNames.RbacAuthorization : null,
            false,
            true
        );
    }

    private static List<WayIn> ForKeyVault()
    {
        const string vault = ResourceTypes.KeyVault;
        return
        [
            Manage(vault, vault + "/write", AccessLevel.TakeOver, "can let itself in", SettingNames.RbacAuthorization),
            Manage(vault, vault + "/accesspolicies/write", AccessLevel.TakeOver, "can let itself in", SettingNames.RbacAuthorization),
            Use(vault, vault + "/secrets/getsecret/action", AccessLevel.ReadData, "reads secrets"),
            Use(vault, vault + "/secrets/backup/action", AccessLevel.ReadData, "copies secrets"),
            Use(vault, vault + "/keys/decrypt/action", AccessLevel.ReadData, "uses keys"),
            Use(vault, vault + "/keys/unwrap/action", AccessLevel.ReadData, "uses keys"),
            Use(vault, vault + "/keys/sign/action", AccessLevel.ReadData, "uses keys"),
            Use(vault, vault + "/keys/release/action", AccessLevel.ReadData, "copies keys"),
            // Azure deployments fetch secrets for whoever starts them, whatever the vault's own roles say.
            Manage(vault, DeployFromVault, AccessLevel.ReadData, "can read secrets through a deployment", SettingNames.TemplateDeployment, false),
            Use(vault, vault + "/secrets/setsecret/action", AccessLevel.Change, "replaces secrets"),
            Use(vault, vault + "/certificates/import/action", AccessLevel.Change, "manages certificates"),
            Use(vault, vault + "/certificates/create/action", AccessLevel.Change, "manages certificates"),
        ];
    }

    private static List<WayIn> ForStorage()
    {
        const string storage = ResourceTypes.StorageAccount;
        const string keysOff = SettingNames.SharedKeyAccess;
        return
        [
            Use(storage, storage + "/blobservices/containers/blobs/read", AccessLevel.ReadData, "reads files"),
            Use(storage, storage + "/fileservices/fileshares/files/read", AccessLevel.ReadData, "reads file shares"),
            Use(storage, storage + "/queueservices/queues/messages/read", AccessLevel.ReadData, "reads queues"),
            Use(storage, storage + "/queueservices/queues/messages/process/action", AccessLevel.ReadData, "reads queues"),
            Use(storage, storage + "/tableservices/tables/entities/read", AccessLevel.ReadData, "reads tables"),
            Manage(storage, storage + "/listkeys/action", AccessLevel.ReadData, "can read the account keys", keysOff, false),
            Manage(storage, storage + "/regeneratekey/action", AccessLevel.ReadData, "can make new account keys", keysOff, false),
            Manage(storage, storage + "/listaccountsas/action", AccessLevel.ReadData, "can make access links", keysOff, false),
            Manage(storage, storage + "/listservicesas/action", AccessLevel.ReadData, "can make access links", keysOff, false),
            // Keys that are turned off can be turned on again by whoever may change the account.
            Manage(storage, storage + "/write", AccessLevel.Change, "can change it"),
        ];
    }

    private static List<WayIn> ForComputing()
    {
        const string machine = ResourceTypes.VirtualMachine;
        const string cluster = ResourceTypes.Kubernetes;
        const string registry = ResourceTypes.ContainerRegistry;
        const string site = ResourceTypes.WebApp;
        const string localAccounts = SettingNames.LocalAuthDisabled;
        return
        [
            Manage(machine, machine + "/runcommand/action", AccessLevel.TakeOver, "can run code on it"),
            Manage(machine, machine + "/runcommands/write", AccessLevel.TakeOver, "can run code on it"),
            Manage(machine, machine + "/extensions/write", AccessLevel.TakeOver, "can run code on it"),
            Use(machine, machine + "/loginasadmin/action", AccessLevel.TakeOver, "can sign in as admin"),
            // Any signed-in user can ask the machine for a token of its identity.
            Use(machine, machine + "/login/action", AccessLevel.TakeOver, "can sign in to it"),
            Manage(cluster, cluster + "/listclusteradmincredential/action", AccessLevel.TakeOver, "can sign in as cluster admin", localAccounts),
            // Without Entra sign-in, every cluster user is a cluster admin.
            Manage(cluster, cluster + "/listclusterusercredential/action", AccessLevel.TakeOver, "can sign in as cluster admin", SettingNames.EntraSignIn),
            Manage(cluster, cluster + "/runcommand/action", AccessLevel.TakeOver, "can run code on it"),
            Use(cluster, cluster + "/rbac.authorization.k8s.io/clusterrolebindings/write", AccessLevel.TakeOver, "is cluster admin"),
            Use(cluster, cluster + "/secrets/read", AccessLevel.ReadData, "reads cluster secrets"),
            Manage(registry, registry + "/push/write", AccessLevel.ReadData, "can replace images"),
            Manage(registry, registry + "/pull/read", AccessLevel.ReadData, "pulls images"),
            Manage(registry, registry + "/listcredentials/action", AccessLevel.ReadData, "can read the admin password", SettingNames.AdminUser, false),
            Use(registry, registry + "/repositories/content/read", AccessLevel.ReadData, "pulls images"),
            Manage(site, site + "/write", AccessLevel.TakeOver, "can run code on it"),
            Manage(site, site + "/publishxml/action", AccessLevel.TakeOver, "can run code on it"),
            Manage(site, site + "/config/list/action", AccessLevel.ReadData, "reads its settings and secrets"),
            Manage(ManagedIdentity, ManagedIdentity + "/federatedidentitycredentials/write", AccessLevel.TakeOver, "can sign in as it"),
            Manage(ManagedIdentity, ManagedIdentity + "/assign/action", AccessLevel.TakeOver, "can give it to a resource"),
            // The built-in Managed Identity Operator role names the identity in the middle.
            Manage(ManagedIdentity, ManagedIdentity + "/any/assign/action", AccessLevel.TakeOver, "can give it to a resource"),
            .. CodeRunningTypes.Select(resourceType =>
                Manage(resourceType, resourceType + "/write", AccessLevel.TakeOver, "can run code on it")
            ),
            Manage(ResourceTypes.ScaleSet, ResourceTypes.ScaleSet + "/extensions/write", AccessLevel.TakeOver, "can run code on it"),
            // The sign-in roles name single machines, and work on the ones in a scale set too.
            Use(ResourceTypes.ScaleSet, machine + "/loginasadmin/action", AccessLevel.TakeOver, "can sign in as admin"),
            Use(ResourceTypes.ScaleSet, machine + "/login/action", AccessLevel.TakeOver, "can sign in to it"),
            Manage(ResourceTypes.ScaleSet, ResourceTypes.ScaleSet + "/virtualmachines/runcommand/action", AccessLevel.TakeOver, "can run code on it"),
            Manage(ArcMachine, ArcMachine + "/extensions/write", AccessLevel.TakeOver, "can run code on it"),
            Use(ArcMachine, ArcMachine + "/loginasadmin/action", AccessLevel.TakeOver, "can sign in as admin"),
            Use(ArcMachine, ArcMachine + "/login/action", AccessLevel.TakeOver, "can sign in to it"),
        ];
    }

    private static List<WayIn> ForDatabases()
    {
        const string sql = ResourceTypes.SqlServer;
        const string cosmos = ResourceTypes.CosmosDB;
        const string redis = ResourceTypes.Redis;
        const string keysOff = SettingNames.LocalAuthDisabled;
        return
        [
            Manage(sql, sql + "/administrators/write", AccessLevel.TakeOver, "can make itself admin"),
            Manage(sql, sql + "/databases/write", AccessLevel.ReadData, "can copy its databases", worksInside: true),
            Manage(sql, sql + "/write", AccessLevel.TakeOver, "can reset the admin password", SettingNames.EntraOnlySignIn),
            Manage(ResourceTypes.PostgreSql, ResourceTypes.PostgreSql + "/administrators/write", AccessLevel.TakeOver, "can make itself admin"),
            Manage(ResourceTypes.PostgreSql, ResourceTypes.PostgreSql + "/write", AccessLevel.TakeOver, "can reset the admin password"),
            Manage(ResourceTypes.MySql, ResourceTypes.MySql + "/administrators/write", AccessLevel.TakeOver, "can make itself admin"),
            Manage(ResourceTypes.MySql, ResourceTypes.MySql + "/write", AccessLevel.TakeOver, "can reset the admin password"),
            Manage(cosmos, cosmos + "/sqlroleassignments/write", AccessLevel.TakeOver, "can let itself in"),
            Manage(cosmos, cosmos + "/listkeys/action", AccessLevel.ReadData, "can read the account keys", keysOff),
            Manage(cosmos, cosmos + "/readonlykeys/action", AccessLevel.ReadData, "can read the read-only keys", keysOff),
            // This one ends in “read”, so the plain Reader role includes it.
            Manage(cosmos, cosmos + "/readonlykeys/read", AccessLevel.ReadData, "can read the read-only keys", keysOff),
            Manage(cosmos, cosmos + "/listconnectionstrings/action", AccessLevel.ReadData, "can read the account keys", keysOff),
            Manage(redis, redis + "/accesspolicyassignments/write", AccessLevel.TakeOver, "can let itself in"),
            Manage(redis, redis + "/listkeys/action", AccessLevel.ReadData, "can read the access keys", keysOff),
        ];
    }

    private static List<WayIn> ForMessaging()
    {
        List<WayIn> ways = [];
        foreach (string resourceType in new List<string> { ResourceTypes.ServiceBus, ResourceTypes.EventHub })
        {
            ways.Add(Use(resourceType, resourceType + "/messages/receive/action", AccessLevel.ReadData, "reads messages"));
            ways.Add(Use(resourceType, resourceType + "/messages/send/action", AccessLevel.Change, "sends messages"));
            ways.Add(
                Manage(
                    resourceType,
                    resourceType + "/authorizationrules/listkeys/action",
                    AccessLevel.ReadData,
                    "can read the access keys",
                    SettingNames.LocalAuthDisabled
                )
            );
        }
        return ways;
    }

}
