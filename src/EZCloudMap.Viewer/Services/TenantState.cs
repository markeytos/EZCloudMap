using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Samples;

namespace EZCloudMap.Viewer.Services;

/// The snapshot on screen. It lives only in this browser tab.
public class TenantState
{
    private readonly List<byte[]> _trustedCAs = [];
    private Snapshot? _current;
    private Snapshot? _baseline;

    public TenantReport? Report { get; private set; }
    public bool IsSample { get; private set; }
    public event Action? Changed;

    public int TrustedCACount
    {
        get { return _trustedCAs.Count; }
    }

    public void OpenSample()
    {
        SampleTenant sample = new();
        _trustedCAs.Clear();
        _trustedCAs.AddRange(sample.TrustedCAs);
        _current = sample.Current;
        _baseline = sample.Baseline;
        IsSample = true;
        Rebuild();
    }

    public void Open(Snapshot current, Snapshot? baseline, List<byte[]> trustedCAs)
    {
        _trustedCAs.Clear();
        _trustedCAs.AddRange(trustedCAs);
        _current = current;
        _baseline = baseline;
        IsSample = false;
        Rebuild();
    }

    public void OpenCurrent(Snapshot snapshot)
    {
        ForgetSample();
        _current = snapshot;
        // Comparing two different tenants would report everything as changed.
        if (_baseline?.TenantID != snapshot.TenantID)
        {
            _baseline = null;
        }
        Rebuild();
    }

    public void OpenBaseline(Snapshot snapshot)
    {
        if (_current == null || IsSample)
        {
            throw new InvalidDataException("Open the newer snapshot first, then the older one.");
        }
        if (_current.TenantID != snapshot.TenantID)
        {
            throw new InvalidDataException("These two snapshots are from different tenants.");
        }
        if (snapshot.ScannedAt > _current.ScannedAt)
        {
            throw new InvalidDataException("This snapshot is newer than the one that is open.");
        }
        _baseline = snapshot;
        Rebuild();
    }

    public void AddTrustedCA(byte[] certificate)
    {
        ForgetSample();
        _trustedCAs.Add(certificate);
        if (_current != null)
        {
            Rebuild();
        }
    }

    private void ForgetSample()
    {
        if (IsSample)
        {
            _current = null;
            _baseline = null;
            _trustedCAs.Clear();
            Report = null;
            IsSample = false;
        }
    }

    private void Rebuild()
    {
        Report = new TenantReport(_current!, _baseline, _trustedCAs);
        Changed?.Invoke();
    }
}
