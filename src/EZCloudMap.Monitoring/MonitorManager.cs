using System.IO.Compression;
using System.Text.Json;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Services;
using Microsoft.Extensions.Logging;

namespace EZCloudMap.Monitoring;

public class MonitorManager
{
    // The alert rules in deploy/azure/alerts.bicep search for these words, and expect the severity
    // right after the change one. Change both together.
    public const string ChangeMessage = "EZCloudMap change";
    public const string LostViewMessage = "EZCloudMap lost view";
    public const string StorageAccessMessage = "EZCloudMap storage access";
    public const string PortalAccessMessage = "EZCloudMap portal access";
    public const string ScanDoneMessage = "EZCloudMap scan done";

    private const string AutomaticApprover = "First scan";
    private const string ScanFolder = "scans/";
    private const string BaselineFolder = "baselines/";
    private const string ApprovalFolder = "approvals/";
    private const string TrustedCAFolder = "trusted-cas/";
    private const string ReportFolder = "reports/";
    private const string ScanExtension = "json.gz";
    private const string TimeFormat = "yyyy-MM-ddTHH-mm-ss.fffffff";
    private const int LongestReason = 300;
    private const string NotInBaseline =
        "It could not be read when the baseline was approved. Approve a newer scan as the baseline to watch it.";

    // A run that hangs would hold the lock and keep every later run from starting.
    private static readonly TimeSpan LongestRun = TimeSpan.FromHours(2);

    private readonly IMonitorStore _store;
    private readonly IRunLock _runLock;
    private readonly IAzureReader _reader;
    private readonly IChangeActorFinder _actorFinder;
    private readonly StorageAccessChecker _storageAccessChecker;
    private readonly PortalAccessChecker _portalAccessChecker;
    private readonly TimeProvider _clock;
    private readonly ILogger<MonitorManager> _logger;

    public MonitorManager(
        IMonitorStore store,
        IRunLock runLock,
        IAzureReader reader,
        IChangeActorFinder actorFinder,
        StorageAccessChecker storageAccessChecker,
        PortalAccessChecker portalAccessChecker,
        TimeProvider clock,
        ILogger<MonitorManager> logger
    )
    {
        _store = store;
        _runLock = runLock;
        _reader = reader;
        _actorFinder = actorFinder;
        _storageAccessChecker = storageAccessChecker;
        _portalAccessChecker = portalAccessChecker;
        _clock = clock;
        _logger = logger;
    }

    /// Scans, reports what is new since the last scan, and stores the result.
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeLimit = new(LongestRun, _clock);
        using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(
            timeLimit.Token,
            cancellationToken
        );
        await using IAsyncDisposable? heldLock = await _runLock.TryTakeAsync(stop.Token);
        if (heldLock == null)
        {
            // If this keeps happening, the line for a finished scan stays away, and that has an alert.
            _logger.LogWarning("Another scan is still running, so this one was skipped.");
            return;
        }
        try
        {
            await ScanAndReportAsync(stop.Token);
        }
        catch (OperationCanceledException ex) when (timeLimit.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"The scan was stopped because it took more than {LongestRun.TotalHours} hours.",
                ex
            );
        }
    }

    public async Task<MonitorOverview> GetStatusAsync(
        string userName,
        bool canApprove,
        CancellationToken cancellationToken
    )
    {
        BaselineRecord? baseline = await ReadBaselineRecordAsync(cancellationToken);
        ScanReport? report = await ReadReportAsync(cancellationToken);
        return new MonitorOverview(
            userName,
            canApprove,
            report?.ScannedAt,
            baseline,
            baseline == null ? report?.WaitingForAccess : null,
            report?.UnwatchedAreas,
            report?.StorageAccess,
            canApprove ? report?.PortalAccess : null,
            GetOpenChanges(report, baseline).Select(change => change.Actor).ToList()
        );
    }

    /// Compressed JSON.
    public async Task<byte[]?> GetLatestScanFileAsync(CancellationToken cancellationToken)
    {
        return (await ReadNewestOfTimeAsync(ScanFolder, cancellationToken))?.Content;
    }

    public async Task<byte[]?> GetBaselineFileAsync(CancellationToken cancellationToken)
    {
        BaselineRecord? baseline = await ReadBaselineRecordAsync(cancellationToken);
        return baseline == null
            ? null
            : await _store.ReadAsync(GetName(ScanFolder, baseline.ScannedAt, ScanExtension), cancellationToken);
    }

    /// An approval ends with the baseline it was given for, or when its change goes away. If the same
    /// change comes back later, someone has to look at it again.
    public async Task<List<ChangeApproval>> ReadApprovalsAsync(CancellationToken cancellationToken)
    {
        BaselineRecord? baseline = await ReadBaselineRecordAsync(cancellationToken);
        List<OpenChange> openChanges = GetOpenChanges(
            await ReadReportAsync(cancellationToken),
            baseline
        );
        List<ChangeApproval> approvals = [];
        foreach (MonitorRecord record in await ReadFolderAsync(ApprovalFolder, cancellationToken))
        {
            approvals.Add(
                JsonSerializer.Deserialize(record.Content, MonitorJsonContext.Default.ChangeApproval)!
            );
        }
        return approvals
            .Where(approval =>
                approval.BaselineScannedAt == baseline?.ScannedAt
                && openChanges.Any(change =>
                    change.Key == approval.ChangeKey && change.FirstSeenOn <= approval.ApprovedOn
                )
            )
            .ToList();
    }

    public async Task<ChangeApproval> ApproveChangeAsync(
        ApprovalRequest? request,
        string approverName,
        CancellationToken cancellationToken
    )
    {
        string reason = request?.Reason?.Trim() ?? "";
        if (request?.ChangeKey == null || reason.Length is 0 or > LongestReason)
        {
            throw new MonitorRequestException(
                $"Give a reason of at most {LongestReason} characters."
            );
        }
        BaselineRecord? baselineRecord = await ReadBaselineRecordAsync(cancellationToken);
        ScanReport? report = await ReadReportAsync(cancellationToken);
        if (baselineRecord == null || report == null)
        {
            throw new MonitorRequestException("There is no baseline to compare with yet.");
        }
        OpenChange? change = GetOpenChanges(report, baselineRecord)
            .Find(change => change.Key == request.ChangeKey);
        if (change == null)
        {
            throw new MonitorRequestException("This change is no longer there. Reload the page.");
        }
        ChangeApproval approval = new(
            change.Key,
            change.Title,
            reason,
            approverName,
            _clock.GetUtcNow(),
            baselineRecord.ScannedAt
        );
        await _store.CreateAsync(
            MakeUniqueName(ApprovalFolder, "json"),
            JsonSerializer.SerializeToUtf8Bytes(approval, MonitorJsonContext.Default.ChangeApproval),
            cancellationToken
        );
        return approval;
    }

    public async Task<BaselineRecord> ApproveBaselineAsync(
        BaselineApprovalRequest? request,
        string approverName,
        CancellationToken cancellationToken
    )
    {
        MonitorRecord? latest = await ReadNewestOfTimeAsync(ScanFolder, cancellationToken);
        if (request == null || latest?.Name != GetName(ScanFolder, request.ScannedAt, ScanExtension))
        {
            throw new MonitorRequestException(
                "A newer scan has finished since you opened this page. Reload it and look again."
            );
        }
        Snapshot scan = await UnpackScanAsync(latest.Content, cancellationToken);
        List<string> emptyAreas = FirstBaselineCheck.FindEmptyAreas(scan);
        if (emptyAreas.Count > 0)
        {
            throw new MonitorRequestException(
                $"This scan found nothing in: {string.Join(", ", emptyAreas)}. EZCloudMap has no access there yet, so this can’t be a baseline."
            );
        }
        List<ScanCoverage> incompleteAreas = GetIncompleteAreas(scan);
        if (incompleteAreas.Count > 0 && !request.AcceptIncompleteAreas)
        {
            string areaNames = string.Join(", ", incompleteAreas.Select(coverage => coverage.Area));
            throw new MonitorRequestException(
                $"This scan could not read everything: {areaNames}. With it as the baseline, changes there would never raise an alert. Fix the access and scan again, or accept the gaps."
            );
        }
        ReportUnwatchedAreas(incompleteAreas, []);
        return await SaveBaselineAsync(request.ScannedAt, approverName, cancellationToken);
    }

    public async Task<List<string>> ReadTrustedCAsAsync(CancellationToken cancellationToken)
    {
        return (await ReadFolderAsync(TrustedCAFolder, cancellationToken))
            .Select(record => Convert.ToBase64String(record.Content))
            .Distinct()
            .ToList();
    }

    public async Task AddTrustedCAAsync(TrustedCARequest? request, CancellationToken cancellationToken)
    {
        byte[] certificate = new byte[(request?.Certificate?.Length ?? 0) + 1];
        bool isBase64 = Convert.TryFromBase64String(
            request?.Certificate ?? "",
            certificate,
            out int certificateLength
        );
        certificate = certificate[..certificateLength];
        if (!isBase64 || !CertificateInspector.IsCACertificate(certificate))
        {
            throw new MonitorRequestException("This file is not a CA certificate.");
        }
        List<string> knownCertificates = await ReadTrustedCAsAsync(cancellationToken);
        if (knownCertificates.Contains(Convert.ToBase64String(certificate)))
        {
            return;
        }
        // Everyone with a role on the storage can read the names, and a fingerprint would give away
        // which CA this is.
        await _store.CreateAsync(MakeUniqueName(TrustedCAFolder, "cer"), certificate, cancellationToken);
    }

    private async Task ScanAndReportAsync(CancellationToken cancellationToken)
    {
        Snapshot current = await new TenantScanner(_reader, _clock).ScanAsync(
            progress => _logger.LogInformation("{Progress}", progress),
            cancellationToken
        );
        ScanReport? previous = await ReadReportAsync(cancellationToken);
        BaselineRecord? baselineRecord = await ReadBaselineRecordAsync(cancellationToken);
        List<string> missingAccess =
            baselineRecord == null
                ? FirstBaselineCheck.FindMissingAccess(
                    current,
                    previous?.ScansWaited > 0 ? previous.UnwatchedAreas : [],
                    previous?.ScansWaited ?? 0
                )
                : [];
        ScanReport report =
            missingAccess.Count > 0
                ? await ReportMissingAccessAsync(missingAccess, previous, current, cancellationToken)
                : await ReportAsync(baselineRecord, previous, current, cancellationToken);

        await SaveScanAsync(current, cancellationToken);
        if (baselineRecord == null && missingAccess.Count == 0)
        {
            await SaveBaselineAsync(current.ScannedAt, AutomaticApprover, cancellationToken);
        }
        // This comes last. If a run is cut off before it, the next one reports again instead of
        // thinking it was already done.
        await _store.CreateAsync(
            GetName(ReportFolder, report.ScannedAt, "json"),
            JsonSerializer.SerializeToUtf8Bytes(report, ScanReportJsonContext.Default.ScanReport),
            cancellationToken
        );
        if (missingAccess.Count > 0)
        {
            _logger.LogInformation(
                ScanDoneMessage + ", but nothing is watched yet. Access is missing to: {MissingAccess}",
                string.Join(", ", missingAccess)
            );
            return;
        }
        _logger.LogInformation(
            ScanDoneMessage + ". {ItemCount} items, {LinkCount} links",
            current.Nodes.Count,
            current.Edges.Count
        );
    }

    /// Says it in one line, instead of one for every area that is empty for the same reason.
    private async Task<ScanReport> ReportMissingAccessAsync(
        List<string> missingAccess,
        ScanReport? previous,
        Snapshot current,
        CancellationToken cancellationToken
    )
    {
        if (previous == null || !missingAccess.SequenceEqual(previous.WaitingForAccess))
        {
            _logger.LogError(
                LostViewMessage
                    + " of the tenant. EZCloudMap is waiting for access to: {MissingAccess}. Until then it keeps no baseline and reports no changes.",
                string.Join(", ", missingAccess)
            );
        }
        StorageAccessReport storageAccess = await _storageAccessChecker.CheckAsync(
            current,
            previous?.StorageAccess,
            cancellationToken
        );
        ReportStorageReaders(storageAccess, previous?.StorageAccess);
        PortalAccessReport? portalAccess = await _portalAccessChecker.CheckAsync(
            previous?.PortalAccess,
            cancellationToken
        );
        ReportPortalAccess(portalAccess, previous?.PortalAccess);
        return new ScanReport(
            current.ScannedAt,
            null,
            missingAccess,
            [],
            GetIncompleteAreas(current),
            storageAccess,
            portalAccess,
            FirstBaselineCheck.IsEveryCoreAreaReadable(current) ? (previous?.ScansWaited ?? 0) + 1 : 0
        );
    }

    private async Task<ScanReport> ReportAsync(
        BaselineRecord? baselineRecord,
        ScanReport? previous,
        Snapshot current,
        CancellationToken cancellationToken
    )
    {
        Snapshot baseline =
            baselineRecord == null
                ? current
                : await ReadScanAsync(baselineRecord.ScannedAt, cancellationToken);
        // While it waited for access, the monitor didn't mention single gaps.
        bool wasWaiting = previous?.WaitingForAccess.Count > 0;
        List<ScanCoverage> unwatchedAreas = GetUnwatchedAreas(baseline, current);
        ReportUnwatchedAreas(unwatchedAreas, wasWaiting ? [] : previous?.UnwatchedAreas ?? []);

        StorageAccessReport storageAccess = await _storageAccessChecker.CheckAsync(
            current,
            previous?.StorageAccess,
            cancellationToken
        );
        string? reportedProblem = wasWaiting ? null : previous?.StorageAccess.Problem;
        if (storageAccess.Problem != null && storageAccess.Problem != reportedProblem)
        {
            _logger.LogError(
                LostViewMessage + " of its own storage. {Detail}",
                RemoveLineBreaks(storageAccess.Problem)
            );
        }
        ReportStorageReaders(storageAccess, previous?.StorageAccess);
        PortalAccessReport? portalAccess = await _portalAccessChecker.CheckAsync(
            previous?.PortalAccess,
            cancellationToken
        );
        if (portalAccess?.Problem != null && (wasWaiting || previous?.PortalAccess?.Problem == null))
        {
            _logger.LogError(
                LostViewMessage + " of who can open its site. {Detail}",
                RemoveLineBreaks(portalAccess.Problem)
            );
        }
        ReportPortalAccess(portalAccess, previous?.PortalAccess);
        List<OpenChange> openChanges = await ReportNewChangesAsync(
            baseline,
            previous?.BaselineScannedAt == baseline.ScannedAt ? previous : null,
            current,
            cancellationToken
        );
        return new ScanReport(
            current.ScannedAt,
            baseline.ScannedAt,
            [],
            openChanges,
            unwatchedAreas,
            storageAccess,
            portalAccess
        );
    }

    /// Returns every change that is open now, including the ones this scan could not look at.
    private async Task<List<OpenChange>> ReportNewChangesAsync(
        Snapshot baseline,
        ScanReport? previous,
        Snapshot current,
        CancellationToken cancellationToken
    )
    {
        TenantGraph currentGraph = new(current);
        TenantGraph baselineGraph = new(baseline);
        List<TenantChange> changes = SnapshotComparer.Compare(baselineGraph, currentGraph);
        HashSet<string> currentKeys = changes.Select(change => change.Key).ToHashSet();
        List<OpenChange> openChanges = (previous?.OpenChanges ?? [])
            .Where(change =>
                currentKeys.Contains(change.Key)
                // A group that is back may still hide its members, but it is no longer deleted.
                || (
                    !change.IsInSightOf(current, baseline)
                    && SnapshotComparer.FindRestoredPrincipal(change.Key, currentGraph) == null
                )
            )
            .ToList();
        HashSet<string> reportedKeys = openChanges.Select(change => change.Key).ToHashSet();
        List<TenantChange> newChanges = changes
            .Where(change => !reportedKeys.Contains(change.Key))
            .ToList();
        // These only differ from the scan before, so the next scan doesn't see them anymore.
        List<TenantChange> passingChanges =
            previous == null
                ? []
                : await FindChangesToNewerItemsAsync(
                    baselineGraph,
                    previous.ScannedAt,
                    currentGraph,
                    cancellationToken
                );
        List<string> closedChangeKeys = (previous?.OpenChanges ?? [])
            .Select(change => change.Key)
            .Except(reportedKeys)
            .ToList();
        passingChanges.AddRange(SnapshotComparer.FindRestored(closedChangeKeys, baselineGraph, currentGraph));
        int openChangeCount = newChanges.Count;
        newChanges.AddRange(passingChanges);
        if (newChanges.Count == 0)
        {
            return openChanges;
        }
        List<ChangeActor> actors = await FindActorsAsync(
            newChanges,
            baseline,
            current,
            previous?.ScannedAt ?? baseline.ScannedAt,
            cancellationToken
        );
        BlindSpotAnalyzer blindSpotAnalyzer = new(currentGraph);
        for (int index = 0; index < newChanges.Count; index++)
        {
            TenantChange change = newChanges[index];
            ChangeActor actor = actors[index];
            _logger.LogWarning(
                ChangeMessage
                    + ". {Severity}. {Title}. {Detail} Who: {Actor} Would Sentinel have seen it: {Sentinel}",
                change.Severity,
                RemoveLineBreaks(change.Title),
                RemoveLineBreaks(change.Detail),
                RemoveLineBreaks(actor.Summary),
                blindSpotAnalyzer.WouldSentinelSee(change).Answer
            );
            if (index < openChangeCount)
            {
                openChanges.Add(
                    new OpenChange(change.Key, change.Title, change.Place, current.ScannedAt, actor)
                );
            }
        }
        return openChanges;
    }

    private async Task<List<TenantChange>> FindChangesToNewerItemsAsync(
        TenantGraph baseline,
        DateTimeOffset previousScannedAt,
        TenantGraph current,
        CancellationToken cancellationToken
    )
    {
        try
        {
            Snapshot previousScan = await ReadScanAsync(previousScannedAt, cancellationToken);
            return SnapshotComparer.CompareNewerItems(baseline, new TenantGraph(previousScan), current);
        }
        catch (UntrustedRecordException ex)
        {
            _logger.LogError(
                StorageAccessMessage
                    + ". {Severity}. The last scan can’t be opened, so changes to anything newer than the baseline were not checked this time. {Reason}",
                Severity.Critical,
                ex.Message
            );
            return [];
        }
    }

    private async Task<List<ChangeActor>> FindActorsAsync(
        List<TenantChange> changes,
        Snapshot baseline,
        Snapshot current,
        DateTimeOffset since,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await _actorFinder.FindAsync(changes, baseline, current, since, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            // Knowing who did it is a bonus. The alert has to go out either way.
            _logger.LogInformation("Looking up who made a change failed: {ErrorType}", ex.GetType().Name);
            return changes
                .Select(change => new ChangeActor(
                    change.Key,
                    ActorStates.Unknown,
                    [],
                    null,
                    "Unknown. The lookup failed."
                ))
                .ToList();
        }
    }

    private void ReportStorageReaders(StorageAccessReport current, StorageAccessReport? previous)
    {
        foreach (StorageAccessHolder reader in current.Readers)
        {
            StorageAccessHolder? earlier = previous?.Readers.Find(holder => holder.Key == reader.Key);
            bool canNowDecrypt = reader.CanUseKey == true && earlier?.CanUseKey != true;
            if (earlier != null && !canNowDecrypt)
            {
                continue;
            }
            string keyAnswer = reader.CanUseKey switch
            {
                true => "The encryption key is open to them too, so every stored scan can be read.",
                false => "The encryption key is not open to them, so they can’t read what is in the files.",
                null => "The scan can’t tell if the encryption key is open to them too.",
            };
            _logger.LogWarning(
                StorageAccessMessage + ". {Severity}. {Explanation} {KeyAnswer}",
                reader.CanUseKey == true ? Severity.Critical : Severity.High,
                RemoveLineBreaks(reader.Explanation),
                keyAnswer
            );
        }
    }

    private void ReportPortalAccess(PortalAccessReport? current, PortalAccessReport? previous)
    {
        if (current?.CheckedOn == null)
        {
            return;
        }
        if (!current.IsAssignmentRequired && previous?.IsAssignmentRequired != false)
        {
            _logger.LogWarning(
                PortalAccessMessage
                    + ". {Severity}. Everyone in the tenant can now sign in, because the sign-in app no longer requires an assignment. The site still refuses people without a role.",
                Severity.High
            );
        }
        if (previous?.CheckedOn == null)
        {
            // Nobody can tell who was let in on purpose, so someone has to look at the list once.
            _logger.LogWarning(
                PortalAccessMessage
                    + ". {Severity}. First check. These can open the site, so make sure you know all of them: {Users}.",
                Severity.Medium,
                current.Users.Count == 0
                    ? "nobody yet"
                    : RemoveLineBreaks(
                        string.Join(", ", current.Users.Select(user => $"{user.Name} ({user.Role})"))
                    )
            );
            return;
        }
        HashSet<string> knownUsers = previous
            .Users.Select(user => $"{user.ObjectID}|{user.Role}")
            .ToHashSet();
        foreach (PortalUser user in current.Users)
        {
            if (!knownUsers.Contains($"{user.ObjectID}|{user.Role}"))
            {
                string route = user.ThroughGroup == null ? "" : $", through the group {user.ThroughGroup}";
                _logger.LogWarning(
                    PortalAccessMessage + ". {Severity}. {Name} can now open the site as {Role}{Route}.",
                    Severity.High,
                    RemoveLineBreaks(user.Name),
                    user.Role,
                    RemoveLineBreaks(route)
                );
            }
        }
    }

    private void ReportUnwatchedAreas(List<ScanCoverage> areas, List<ScanCoverage> reportedAreas)
    {
        foreach (ScanCoverage coverage in areas)
        {
            // An area that can be read again but is missing in the baseline needs another fix.
            List<ScanCoverage> reportedAlike = reportedAreas
                .Where(reported => (reported.Detail == NotInBaseline) == (coverage.Detail == NotInBaseline))
                .ToList();
            if (coverage.IsNewGap(reportedAlike))
            {
                _logger.LogError(
                    LostViewMessage + " of {Area}. {Detail}",
                    coverage.Area,
                    RemoveLineBreaks(coverage.Detail)
                );
            }
        }
    }

    private static List<ScanCoverage> GetUnwatchedAreas(Snapshot baseline, Snapshot current)
    {
        List<ScanCoverage> incompleteAreas = GetIncompleteAreas(current);
        List<ScanCoverage> missingInBaseline = GetIncompleteAreas(baseline)
            .Where(coverage => current.IsAreaComplete(coverage.Area))
            .Select(coverage => new ScanCoverage(coverage.Area, coverage.State, NotInBaseline, coverage.UnreadItems))
            .ToList();
        return [.. incompleteAreas, .. missingInBaseline];
    }

    private static List<ScanCoverage> GetIncompleteAreas(Snapshot snapshot)
    {
        return snapshot
            .Coverage.Where(coverage => coverage.State != ScanCoverage.Complete)
            .ToList();
    }

    /// Right after a new baseline, the last report still compares with the old one.
    private static List<OpenChange> GetOpenChanges(ScanReport? report, BaselineRecord? baseline)
    {
        return report != null && report.BaselineScannedAt == baseline?.ScannedAt
            ? report.OpenChanges
            : [];
    }

    // Names come from the tenant, and a line break in one could fake a separate log entry.
    private static string RemoveLineBreaks(string text)
    {
        return new string(text.Select(letter => char.IsControl(letter) ? ' ' : letter).ToArray());
    }

    private async Task<BaselineRecord> SaveBaselineAsync(
        DateTimeOffset scannedAt,
        string approverName,
        CancellationToken cancellationToken
    )
    {
        BaselineRecord baseline = new(scannedAt, approverName, _clock.GetUtcNow());
        await _store.CreateAsync(
            $"{BaselineFolder}{baseline.ApprovedOn.ToString(TimeFormat)}.json",
            JsonSerializer.SerializeToUtf8Bytes(baseline, MonitorJsonContext.Default.BaselineRecord),
            cancellationToken
        );
        return baseline;
    }

    private async Task<BaselineRecord?> ReadBaselineRecordAsync(CancellationToken cancellationToken)
    {
        MonitorRecord? newest = await ReadNewestAsync(BaselineFolder, cancellationToken);
        if (newest != null)
        {
            return JsonSerializer.Deserialize(
                newest.Content,
                MonitorJsonContext.Default.BaselineRecord
            );
        }
        List<string> unreadableNames = await _store.ListNamesAsync(BaselineFolder, cancellationToken);
        if (unreadableNames.Count > 0)
        {
            // Starting over would quietly approve whatever the tenant looks like now.
            throw new UntrustedRecordException(
                "None of the stored baselines can be opened. Check that the encryption key and all its versions still exist."
            );
        }
        return null;
    }

    private async Task<ScanReport?> ReadReportAsync(CancellationToken cancellationToken)
    {
        MonitorRecord? newest = await ReadNewestOfTimeAsync(ReportFolder, cancellationToken);
        return newest == null
            ? null
            : JsonSerializer.Deserialize(newest.Content, ScanReportJsonContext.Default.ScanReport);
    }

    private async Task<MonitorRecord?> ReadNewestOfTimeAsync(
        string folder,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset now = _clock.GetUtcNow();
        // Hourly scans add up, so look at the last two months before listing everything.
        List<string> prefixes =
        [
            folder + now.ToString("yyyy-MM"),
            folder + now.AddDays(-now.Day).ToString("yyyy-MM"),
            folder,
        ];
        foreach (string prefix in prefixes)
        {
            MonitorRecord? newest = await ReadNewestAsync(prefix, cancellationToken);
            if (newest != null)
            {
                return newest;
            }
        }
        return null;
    }

    private async Task<MonitorRecord?> ReadNewestAsync(string prefix, CancellationToken cancellationToken)
    {
        List<string> names = await _store.ListNamesAsync(prefix, cancellationToken);
        names.Reverse();
        foreach (string name in names)
        {
            MonitorRecord? record = await TryReadAsync(name, cancellationToken);
            if (record != null)
            {
                return record;
            }
        }
        return null;
    }

    private async Task<List<MonitorRecord>> ReadFolderAsync(
        string folder,
        CancellationToken cancellationToken
    )
    {
        List<MonitorRecord> records = [];
        foreach (string name in await _store.ListNamesAsync(folder, cancellationToken))
        {
            MonitorRecord? record = await TryReadAsync(name, cancellationToken);
            if (record != null)
            {
                records.Add(record);
            }
        }
        return records;
    }

    /// Leaves out a record that EZCloudMap didn't write, and raises an alert. If one planted file could
    /// stop a scan, planting it would be an easy way to switch the monitor off.
    private async Task<MonitorRecord?> TryReadAsync(string name, CancellationToken cancellationToken)
    {
        try
        {
            return new MonitorRecord(name, await _store.ReadAsync(name, cancellationToken));
        }
        catch (UntrustedRecordException ex)
        {
            _logger.LogError(
                StorageAccessMessage
                    + ". {Severity}. The record {Name} was not written by EZCloudMap, or was changed. {Reason} It was left out.",
                Severity.Critical,
                RemoveLineBreaks(name),
                ex.Message
            );
            return null;
        }
    }

    private async Task<Snapshot> ReadScanAsync(
        DateTimeOffset scannedAt,
        CancellationToken cancellationToken
    )
    {
        string name = GetName(ScanFolder, scannedAt, ScanExtension);
        return await UnpackScanAsync(
            await _store.ReadAsync(name, cancellationToken),
            cancellationToken
        );
    }

    private static async Task<Snapshot> UnpackScanAsync(
        byte[] compressedScan,
        CancellationToken cancellationToken
    )
    {
        using MemoryStream compressed = new(compressedScan);
        using GZipStream content = new(compressed, CompressionMode.Decompress);
        return await SnapshotSerializer.DeserializeAsync(content, cancellationToken);
    }

    private async Task SaveScanAsync(Snapshot snapshot, CancellationToken cancellationToken)
    {
        using MemoryStream compressed = new();
        using (GZipStream gzip = new(compressed, CompressionLevel.Optimal, leaveOpen: true))
        {
            gzip.Write(SnapshotSerializer.Serialize(snapshot));
        }
        await _store.CreateAsync(
            GetName(ScanFolder, snapshot.ScannedAt, ScanExtension),
            compressed.ToArray(),
            cancellationToken
        );
    }

    private static string GetName(string folder, DateTimeOffset scannedAt, string extension)
    {
        return $"{folder}{scannedAt.ToUniversalTime().ToString(TimeFormat)}.{extension}";
    }

    private string MakeUniqueName(string folder, string extension)
    {
        return $"{folder}{_clock.GetUtcNow().ToString(TimeFormat)}-{Guid.NewGuid():N}.{extension}";
    }

    private class MonitorRecord
    {
        public string Name { get; }
        public byte[] Content { get; }

        public MonitorRecord(string name, byte[] content)
        {
            Name = name;
            Content = content;
        }
    }
}
