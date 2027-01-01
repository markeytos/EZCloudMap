using System.CommandLine;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Cli;

public static class ReportCommand
{
    public const int FoundProblemsExitCode = 2;

    public static Command Create()
    {
        Argument<FileInfo> snapshotArgument = new("snapshot")
        {
            Description = "The snapshot file to report on.",
        };
        Option<FileInfo?> baselineOption = new("--baseline")
        {
            Description = "An older snapshot. Also lists what changed since then.",
        };
        Option<FileInfo[]> trustedOption = SharedOptions.CreateTrustedCA();
        Option<Severity?> failOption = new("--fail-on")
        {
            Description = "Exit with code 2 if anything this severe or worse is found. For pipelines.",
        };
        Command command = new("report", "List findings, blind spots and changes.");
        command.Arguments.Add(snapshotArgument);
        command.Options.Add(baselineOption);
        command.Options.Add(trustedOption);
        command.Options.Add(failOption);
        command.SetAction(
            (parseResult, cancellationToken) =>
                ReportAsync(
                    parseResult.GetValue(snapshotArgument)!,
                    parseResult.GetValue(baselineOption),
                    parseResult.GetValue(trustedOption) ?? [],
                    parseResult.GetValue(failOption),
                    cancellationToken
                )
        );
        return command;
    }

    private static async Task<int> ReportAsync(
        FileInfo snapshotFile,
        FileInfo? baselineFile,
        FileInfo[] trustedCAFiles,
        Severity? failOn,
        CancellationToken cancellationToken
    )
    {
        TenantReport report;
        try
        {
            Snapshot snapshot = await SharedOptions.ReadSnapshotAsync(snapshotFile, cancellationToken);
            Snapshot? baseline = baselineFile == null
                ? null
                : await SharedOptions.ReadSnapshotAsync(baselineFile, cancellationToken);
            report = new TenantReport(snapshot, baseline, SharedOptions.ReadTrustedCAs(trustedCAFiles));
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
        Print(report);
        bool hasProblem =
            report.Findings.Any(finding => finding.Severity >= failOn)
            || report.Changes.Any(change => change.Severity >= failOn);
        return hasProblem ? FoundProblemsExitCode : 0;
    }

    private static void Print(TenantReport report)
    {
        Console.WriteLine($"{report.Snapshot.TenantName}, scanned {report.Snapshot.ScannedAt:u}");
        foreach (ScanCoverage coverage in report.Snapshot.Coverage.Where(coverage => coverage.State != ScanCoverage.Complete))
        {
            Console.WriteLine($"  Not fully scanned: {coverage.Area} ({coverage.State})");
        }
        if (report.Baseline != null)
        {
            Console.WriteLine($"\nChanges since {report.Baseline.Snapshot.ScannedAt:u}: {report.Changes.Count}");
            foreach (TenantChange change in report.Changes)
            {
                SentinelVerdict verdict = report.BlindSpotAnalyzer.WouldSentinelSee(change);
                Console.WriteLine($"  {change.Severity, -8} {change.Title}. {change.Detail}");
                Console.WriteLine($"           Would Sentinel have seen it? {verdict.Answer}. {verdict.Reason}");
            }
        }
        Console.WriteLine($"\nFindings: {report.Findings.Count}");
        foreach (Finding finding in report.Findings)
        {
            Console.WriteLine($"  {finding.Severity, -8} {finding.Title}. {finding.Reason}");
        }
        bool hasUnreadAreas = report.BlindSpots.UnreadAreas.Count > 0;
        Console.WriteLine($"\nBlind spots: {(hasUnreadAreas ? "at least " : "")}{report.BlindSpots.Count}");
        if (hasUnreadAreas)
        {
            Console.WriteLine($"  There may be more, because these areas were not read in full: {string.Join(", ", report.BlindSpots.UnreadAreas)}");
        }
        foreach (SignalRow row in report.BlindSpots.Signals)
        {
            PrintSubscriptions("Not true for", SignalState.No, row, report.BlindSpots);
            PrintSubscriptions("Can’t tell for", SignalState.CantTell, row, report.BlindSpots);
        }
        foreach (BlindSpot blindSpot in report.BlindSpots.Quietened.Concat(report.BlindSpots.Unwatched))
        {
            Console.WriteLine($"  {blindSpot.Severity, -8} {blindSpot.Title}. {blindSpot.Detail}");
        }
    }

    private static void PrintSubscriptions(string introduction, SignalState state, SignalRow row, BlindSpotReport blindSpots)
    {
        List<string> subscriptionNames = blindSpots
            .Subscriptions.Where((_, index) => row.States[index] == state)
            .Select(subscription => subscription.Name)
            .ToList();
        if (subscriptionNames.Count > 0)
        {
            Console.WriteLine($"  {introduction} {string.Join(", ", subscriptionNames)}: {row.Signal}");
        }
    }
}
