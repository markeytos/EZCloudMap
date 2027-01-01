using EZCloudMap.Monitoring;

namespace EZCloudMap.Tests.Fakes;

public class InMemoryMonitorStore : IMonitorStore
{
    public SortedDictionary<string, byte[]> Records { get; } = new(StringComparer.Ordinal);

    public Task<List<string>> ListNamesAsync(string prefix, CancellationToken cancellationToken)
    {
        return Task.FromResult(Records.Keys.Where(name => name.StartsWith(prefix)).ToList());
    }

    public Task<byte[]> ReadAsync(string name, CancellationToken cancellationToken)
    {
        return Records.TryGetValue(name, out byte[]? content)
            ? Task.FromResult(content)
            : throw new UntrustedRecordException("It is missing.");
    }

    public Task CreateAsync(string name, byte[] content, CancellationToken cancellationToken)
    {
        Records.TryAdd(name, content);
        return Task.CompletedTask;
    }
}
