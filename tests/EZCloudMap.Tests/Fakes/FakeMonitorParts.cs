using EZCloudMap.Monitoring;

namespace EZCloudMap.Tests.Fakes;

public class FakeRunLock : IRunLock, IAsyncDisposable
{
    public bool IsHeld { get; set; }

    public Task<IAsyncDisposable?> TryTakeAsync(CancellationToken cancellationToken)
    {
        if (IsHeld)
        {
            return Task.FromResult<IAsyncDisposable?>(null);
        }
        IsHeld = true;
        return Task.FromResult<IAsyncDisposable?>(this);
    }

    public ValueTask DisposeAsync()
    {
        IsHeld = false;
        return ValueTask.CompletedTask;
    }
}

public class FakeOwnIdentity : IOwnIdentity
{
    private readonly string? _objectID;

    public string? AppName { get; } = FakeMonitor.OwnAppName;

    public FakeOwnIdentity(string? objectID)
    {
        _objectID = objectID;
    }

    public Task<string?> GetObjectIDAsync(CancellationToken cancellationToken)
    {
        return Task.FromResult(_objectID);
    }
}

public static class FakeMonitor
{
    public const string OwnObjectID = "monitor1";
    public const string OwnAppName = "ezcloudmap-app";

    public static StorageAccessChecker CreateChecker(string? ownObjectID = OwnObjectID)
    {
        return new StorageAccessChecker(
            HistoryContainerAddress.FromText(FakeBlobService.ContainerURL),
            EncryptionKeyAddress.FromText(FakeKeyVault.KeyURL),
            new FakeOwnIdentity(ownObjectID)
        );
    }

    public static MonitorManager Create(
        IMonitorStore store,
        IRunLock runLock,
        FakeAzureReader reader,
        TimeProvider clock,
        ListLogger<MonitorManager> logger,
        FakeAzureReader? siteReader = null
    )
    {
        return new MonitorManager(
            store, runLock, reader, new ChangeActorFinder(reader, clock), CreateChecker(),
            new PortalAccessChecker(siteReader ?? reader, clock, siteReader == null ? null : OwnAppName), clock, logger
        );
    }
}
