using System.Globalization;
using System.Net;
using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Monitoring;

public interface IChangeActorFinder
{
    /// One answer for every change, in the same order.
    Task<List<ChangeActor>> FindAsync(
        List<TenantChange> changes,
        Snapshot baseline,
        Snapshot current,
        DateTimeOffset since,
        CancellationToken cancellationToken
    );
}

/// Looks up who made a change. It only names someone when the log leaves no other candidate.
public class ChangeActorFinder : IChangeActorFinder
{
    private const string EntraLog = "entra";
    private static readonly TimeSpan LongestLookup = TimeSpan.FromSeconds(30);

    private readonly IAzureReader _reader;
    private readonly TimeProvider _clock;
    private readonly ChangeLogReader _logReader;

    public ChangeActorFinder(IAzureReader reader, TimeProvider clock)
    {
        _reader = reader;
        _clock = clock;
        _logReader = new ChangeLogReader(reader);
    }

    public async Task<List<ChangeActor>> FindAsync(
        List<TenantChange> changes,
        Snapshot baseline,
        Snapshot current,
        DateTimeOffset since,
        CancellationToken cancellationToken
    )
    {
        Dictionary<string, CloudEdge> edgesByKey = baseline
            .Edges.Concat(current.Edges)
            .DistinctBy(edge => edge.Key)
            .ToDictionary(edge => edge.Key);
        List<ChangeTrace> traces = changes
            .Select(change => new ChangeTrace(change, FindEdge(change, edgesByKey)))
            .ToList();
        // Alerts wait for this, so a slow log gets a limit and then counts as unreadable.
        using CancellationTokenSource timeLimit = new(LongestLookup, _clock);
        using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(
            timeLimit.Token,
            cancellationToken
        );
        LogContent[] logs = await Task.WhenAll(
            traces
                .Select(GetLogName)
                .Distinct()
                .Select(logName => ReadLogAsync(logName, since, stop.Token, cancellationToken))
        );
        Dictionary<string, LogContent> logsByName = logs.ToDictionary(log => log.Name);
        Dictionary<string, string> appNames = await ReadAppNamesAsync(
            logs.SelectMany(log => log.Entries)
                .Where(entry => traces.Any(trace => trace.IsLeftBy(entry)))
                .ToList(),
            stop.Token,
            cancellationToken
        );
        return traces
            .Select(trace => Describe(trace, logsByName[GetLogName(trace)], appNames))
            .ToList();
    }

    /// The key of a changed setting starts with the key of the link that has the setting.
    private static CloudEdge? FindEdge(TenantChange change, Dictionary<string, CloudEdge> edgesByKey)
    {
        string key = change.Key[1..];
        while (key.Length > 0)
        {
            if (edgesByKey.TryGetValue(key, out CloudEdge? edge))
            {
                return edge;
            }
            key = key[..Math.Max(key.LastIndexOf('|'), 0)];
        }
        return null;
    }

    private static string GetLogName(ChangeTrace trace)
    {
        return trace.IsInEntra ? EntraLog : ChangeLogReader.GetActivityLogScope(trace.AzureID);
    }

    private async Task<LogContent> ReadLogAsync(
        string logName,
        DateTimeOffset since,
        CancellationToken stopToken,
        CancellationToken callerToken
    )
    {
        bool isEntra = logName == EntraLog;
        DateTimeOffset until = _clock.GetUtcNow();
        try
        {
            List<LogEntry> entries = isEntra
                ? await _logReader.ReadAuditLogAsync(since, until, stopToken)
                : await _logReader.ReadActivityLogAsync(logName, since, until, stopToken);
            return new LogContent(logName, entries, null);
        }
        catch (Exception ex) when (!callerToken.IsCancellationRequested)
        {
            // Whatever goes wrong here, the alert itself matters more.
            string source = isEntra ? "The Entra audit log" : "The Azure activity log";
            string reason = ex switch
            {
                AzureReadException { StatusCode: HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized } =>
                    isEntra ? "needs the permission AuditLog.Read.All" : "needs the Reader role there",
                OperationCanceledException => "took too long to answer",
                _ => "could not be read",
            };
            return new LogContent(logName, [], $"{source} {reason}.");
        }
    }

    private async Task<Dictionary<string, string>> ReadAppNamesAsync(
        List<LogEntry> entries,
        CancellationToken stopToken,
        CancellationToken callerToken
    )
    {
        List<string> unnamedIDs = entries
            .Where(entry => entry.ActorName == null && Guid.TryParse(entry.ActorID, out _))
            .Select(entry => entry.ActorID)
            .Distinct()
            .ToList();
        if (unnamedIDs.Count == 0)
        {
            return [];
        }
        try
        {
            List<JsonElement> apps = await _reader.GetDirectoryObjectsAsync(unnamedIDs, stopToken);
            return apps.Where(app => app.GetText("displayName") != null)
                .ToDictionary(app => app.GetText("id")!, app => app.GetText("displayName")!);
        }
        catch (Exception) when (!callerToken.IsCancellationRequested)
        {
            // The ID alone still says who it was.
            return [];
        }
    }

    private static ChangeActor Describe(
        ChangeTrace trace,
        LogContent log,
        Dictionary<string, string> appNames
    )
    {
        List<LogEntry> entries = log.Entries.Where(trace.IsLeftBy).ToList();
        List<string> names = entries
            .DistinctBy(entry => entry.ActorID.ToLowerInvariant())
            .Select(entry => entry.ActorName ?? appNames.GetValueOrDefault(entry.ActorID) ?? entry.ActorID)
            .ToList();
        if (names.Count == 0)
        {
            string reason =
                trace.WhyNotTraceable
                ?? log.Problem
                ?? "Nothing in the log fits. It can run a few minutes behind.";
            return new ChangeActor(trace.ChangeKey, ActorStates.Unknown, names, null, $"Unknown. {reason}");
        }
        if (names.Count > 1)
        {
            string candidates = string.Join(", ", names);
            return new ChangeActor(
                trace.ChangeKey,
                ActorStates.Several,
                names,
                null,
                $"Not certain. The log fits each of these: {candidates}."
            );
        }
        DateTimeOffset changedOn = entries.Max(entry => entry.LoggedOn).ToUniversalTime();
        string time = changedOn.ToString("d MMM yyyy, HH:mm", CultureInfo.InvariantCulture) + " UTC";
        string summary = trace.IsExactInLog()
            ? $"{names[0]}, {time}."
            : $"{names[0]}, the only one the log shows changing it, last on {time}.";
        return new ChangeActor(trace.ChangeKey, ActorStates.Found, names, changedOn, summary);
    }

    private class LogContent
    {
        public string Name { get; }
        public List<LogEntry> Entries { get; }
        public string? Problem { get; }

        public LogContent(string name, List<LogEntry> entries, string? problem)
        {
            Name = name;
            Entries = entries;
            Problem = problem;
        }
    }
}
