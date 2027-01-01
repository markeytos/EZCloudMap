using EZCloudMap.Core.Models;
using EZCloudMap.Core.Threats;

namespace EZCloudMap.Core.Analysis;

/// Everything the dashboard, the command line and the monitor show about one snapshot.
public class TenantReport
{
    public TenantGraph Graph { get; }
    public TenantGraph? Baseline { get; }
    public List<Finding> Findings { get; }
    public List<AppCredential> Credentials { get; }
    public List<NetworkExposure> Exposures { get; }
    public List<TenantChange> Changes { get; }
    public BlindSpotAnalyzer BlindSpotAnalyzer { get; }
    public BlindSpotReport BlindSpots { get; }
    public AccessMapBuilder Maps { get; }
    public ThreatModelBuilder ThreatModels { get; }

    public TenantReport(Snapshot current, Snapshot? baseline, List<byte[]> trustedCACertificates)
    {
        Graph = new TenantGraph(current);
        Baseline = baseline == null ? null : new TenantGraph(baseline);
        Credentials = AppCredential.FindAll(Graph, new CertificateInspector(trustedCACertificates));
        Findings = CheckRunner.Run(Graph, Credentials);
        Exposures = NetworkExposureFinder.FindAll(Graph);
        Changes = Baseline == null ? [] : SnapshotComparer.Compare(Baseline, Graph);
        BlindSpotAnalyzer = new BlindSpotAnalyzer(Graph);
        BlindSpots = BlindSpotAnalyzer.Analyze();
        Maps = new AccessMapBuilder(Graph);
        ThreatModels = new ThreatModelBuilder(Graph, Findings, Credentials);
    }

    public Snapshot Snapshot
    {
        get { return Graph.Snapshot; }
    }
}
