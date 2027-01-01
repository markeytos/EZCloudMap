using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Runs the reads for one area and records honestly how many of them worked.
public class AreaScan
{
    private const int FailuresShown = 3;

    private readonly string _area;
    private readonly List<AzureReadException> _failures = [];
    private readonly List<string> _unreadItems = [];
    private readonly List<string> _notes = [];
    private bool _isWholeAreaInDoubt;
    private int _successes;

    public AreaScan(string area)
    {
        _area = area;
    }

    /// Says why this area can't be trusted even though Azure answered.
    public void AddNote(string note)
    {
        lock (_failures)
        {
            _notes.Add(note);
            _isWholeAreaInDoubt = true;
        }
    }

    public Task<bool> TryReadAsync(Func<Task> read)
    {
        return TryReadAsync(null, read);
    }

    /// A failed item only hides itself: the rest of the area can still be compared.
    public Task ReadEachAsync(List<CloudNode> items, Func<CloudNode, Task> read)
    {
        return Task.WhenAll(items.Select(item => TryReadAsync(item.ID, () => read(item))));
    }

    public Task ReadEachSubscriptionAsync(SnapshotBuilder builder, Func<CloudNode, Task> read)
    {
        List<CloudNode> subscriptions = builder.GetNodes(NodeTypes.Subscription);
        if (subscriptions.Count == 0)
        {
            AddNote("No subscriptions are visible to this account.");
        }
        return ReadEachAsync(subscriptions, read);
    }

    public ScanCoverage GetCoverage()
    {
        if (_failures.Count == 0 && _notes.Count == 0)
        {
            return new ScanCoverage(_area, ScanCoverage.Complete, "");
        }
        List<string> details = _notes.Distinct().ToList();
        if (_failures.Count > 0)
        {
            List<string> reasons = _failures
                .Select(failure => failure.Message)
                .Distinct()
                .Take(FailuresShown)
                .ToList();
            details.Add($"{_failures.Count} reads failed. {string.Join("; ", reasons)}");
        }
        string detail = string.Join(" ", details);
        if (_successes > 0)
        {
            return new ScanCoverage(
                _area,
                ScanCoverage.Partial,
                detail,
                _isWholeAreaInDoubt ? [] : _unreadItems.Distinct().Order(StringComparer.Ordinal).ToList()
            );
        }
        bool isDenied = _failures.Count > 0 && _failures.All(failure => failure.IsDenied);
        return new ScanCoverage(_area, isDenied ? ScanCoverage.Denied : ScanCoverage.Failed, detail);
    }

    private async Task<bool> TryReadAsync(string? itemID, Func<Task> read)
    {
        try
        {
            await read();
            Interlocked.Increment(ref _successes);
            return true;
        }
        catch (AzureReadException ex)
        {
            lock (_failures)
            {
                _failures.Add(ex);
                if (itemID == null)
                {
                    _isWholeAreaInDoubt = true;
                }
                else
                {
                    _unreadItems.Add(itemID);
                }
            }
            return false;
        }
    }
}
