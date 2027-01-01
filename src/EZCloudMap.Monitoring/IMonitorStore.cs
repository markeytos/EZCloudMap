namespace EZCloudMap.Monitoring;

/// Write-once storage. Nothing is ever changed or deleted through it, so the container can carry an
/// immutability policy and history can't be rewritten.
public interface IMonitorStore
{
    /// Names under a prefix, in alphabetical order.
    Task<List<string>> ListNamesAsync(string prefix, CancellationToken cancellationToken);

    /// Throws UntrustedRecordException if the record was not stored by CreateAsync under this name.
    Task<byte[]> ReadAsync(string name, CancellationToken cancellationToken);

    /// Does nothing if the name is already taken. Names are not encrypted, so keep tenant data out.
    Task CreateAsync(string name, byte[] content, CancellationToken cancellationToken);
}
