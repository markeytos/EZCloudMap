using Azure;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;

namespace EZCloudMap.Monitoring;

/// Keeps two runs from reporting the same change twice.
public interface IRunLock
{
    /// Null if another run holds it. Disposing gives it back.
    Task<IAsyncDisposable?> TryTakeAsync(CancellationToken cancellationToken);
}

/// A lease on the container. Azure ends it by itself a minute after a run dies, and reading and
/// writing records goes on as usual meanwhile.
public class BlobRunLock : IRunLock
{
    private static readonly TimeSpan LeaseTime = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan RenewalTime = TimeSpan.FromSeconds(20);

    private readonly BlobContainerClient _container;

    public BlobRunLock(BlobContainerClient container)
    {
        _container = container;
    }

    public async Task<IAsyncDisposable?> TryTakeAsync(CancellationToken cancellationToken)
    {
        BlobLeaseClient lease = _container.GetBlobLeaseClient();
        try
        {
            await lease.AcquireAsync(LeaseTime, cancellationToken: cancellationToken);
        }
        catch (RequestFailedException ex) when (ex.ErrorCode == BlobErrorCode.LeaseAlreadyPresent)
        {
            return null;
        }
        return new HeldLease(lease);
    }

    private class HeldLease : IAsyncDisposable
    {
        private readonly BlobLeaseClient _lease;
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _renewal;

        public HeldLease(BlobLeaseClient lease)
        {
            _lease = lease;
            _renewal = RenewAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await _stop.CancelAsync();
            await _renewal;
            _stop.Dispose();
            try
            {
                await _lease.ReleaseAsync();
            }
            catch (RequestFailedException)
            {
                // It ends by itself within a minute, and the scan is already stored.
            }
        }

        private async Task RenewAsync()
        {
            using PeriodicTimer timer = new(RenewalTime);
            try
            {
                while (await timer.WaitForNextTickAsync(_stop.Token))
                {
                    await _lease.RenewAsync(cancellationToken: _stop.Token);
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or RequestFailedException)
            {
                // Without the lease, the worst case is a change that is reported twice. That is better
                // than throwing away a scan.
            }
        }
    }
}
