using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

public class TenantScanner
{
    private readonly IAzureReader _reader;
    private readonly TimeProvider _clock;

    public TenantScanner(IAzureReader reader, TimeProvider clock)
    {
        _reader = reader;
        _clock = clock;
    }

    public async Task<Snapshot> ScanAsync(
        Action<string> reportProgress,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset scannedAt = _clock.GetUtcNow();
        SnapshotBuilder builder = new();
        reportProgress("Reading Azure resources");
        await new ResourceCollector(_reader).CollectAsync(builder, cancellationToken);
        reportProgress("Reading roles, policies, logging and Sentinel");
        await Task.WhenAll(
            new RoleCollector(_reader).CollectAsync(builder, cancellationToken),
            new PolicyCollector(_reader).CollectAsync(builder, cancellationToken),
            new LoggingCollector(_reader).CollectAsync(builder, cancellationToken),
            new SentinelCollector(_reader, scannedAt).CollectAsync(builder, cancellationToken)
        );
        reportProgress("Reading Entra apps, groups and roles");
        await new EntraCollector(_reader).CollectAsync(builder, cancellationToken);
        RemoveUnusedRoles(builder);
        return builder.Build(scannedAt);
    }

    private static void RemoveUnusedRoles(SnapshotBuilder builder)
    {
        // Azure has hundreds of built-in roles. Keep the ones in use, and every custom one.
        HashSet<string?> usedRoles = builder
            .GetEdges()
            .Select(edge => edge.Settings.GetValueOrDefault(SettingNames.RoleDefinitionID))
            .ToHashSet();
        builder
            .GetNodes(NodeTypes.RoleDefinition)
            .Where(role => !role.IsSettingTrue(SettingNames.CustomRole) && !usedRoles.Contains(role.ID))
            .ToList()
            .ForEach(role => builder.RemoveNode(role.ID));
    }
}
