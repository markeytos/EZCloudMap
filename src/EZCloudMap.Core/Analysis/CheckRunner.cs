using EZCloudMap.Core.Analysis.Checks;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Analysis;

public static class CheckRunner
{
    public static List<Finding> Run(TenantGraph graph, List<AppCredential> credentials)
    {
        List<Finding> findings =
        [
            .. AccessChecks.Run(graph),
            .. NetworkChecks.Run(graph),
            .. DataChecks.Run(graph),
            .. AppChecks.Run(graph, credentials),
            .. ManagementChecks.Run(graph),
            .. FindWayIn(graph),
        ];
        return findings
            .DistinctBy(finding => finding.Key)
            .OrderByDescending(finding => finding.Severity)
            .ThenBy(finding => finding.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static List<Finding> FindWayIn(TenantGraph graph)
    {
        List<MapBox> wayIn = new AccessMapBuilder(graph).FindShortestWayIn();
        if (wayIn.Count == 0)
        {
            return [];
        }
        return
        [
            new Finding(
                "path-internet-to-data",
                FindingAreas.Paths,
                Severity.Critical,
                $"The internet can reach {wayIn[^1].Title} in {wayIn.Count - 1} steps",
                string.Join(" → ", wayIn.Select(box => box.Title)) + ".",
                "Break any one step. Closing the open port is usually quickest.",
                CloudIDs.Internet,
                wayIn.Select(box => box.Key).ToList()
            ),
        ];
    }
}
