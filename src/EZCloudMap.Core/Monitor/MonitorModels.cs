using System.Text.Json.Serialization;

namespace EZCloudMap.Core.Monitor;

public class MonitorStatus
{
    public string UserName { get; }
    public bool CanApprove { get; }
    public DateTimeOffset? LastScan { get; }
    public BaselineRecord? Baseline { get; }

    public MonitorStatus(
        string userName,
        bool canApprove,
        DateTimeOffset? lastScan,
        BaselineRecord? baseline
    )
    {
        UserName = userName;
        CanApprove = canApprove;
        LastScan = lastScan;
        Baseline = baseline;
    }
}

public class BaselineRecord
{
    public DateTimeOffset ScannedAt { get; }
    public string ApprovedBy { get; }
    public DateTimeOffset ApprovedOn { get; }

    public BaselineRecord(DateTimeOffset scannedAt, string approvedBy, DateTimeOffset approvedOn)
    {
        ScannedAt = scannedAt;
        ApprovedBy = approvedBy;
        ApprovedOn = approvedOn;
    }
}

public class BaselineRequest
{
    // The scan the approver was looking at, so a newer one can't slip in unseen.
    public DateTimeOffset ScannedAt { get; }

    public BaselineRequest(DateTimeOffset scannedAt)
    {
        ScannedAt = scannedAt;
    }
}

public class ApprovalRequest
{
    public string ChangeKey { get; }
    public string Reason { get; }

    public ApprovalRequest(string changeKey, string reason)
    {
        ChangeKey = changeKey;
        Reason = reason;
    }
}

public class ChangeApproval
{
    public string ChangeKey { get; }
    public string Title { get; }
    public string Reason { get; }
    public string ApprovedBy { get; }
    public DateTimeOffset ApprovedOn { get; }

    // An approval only counts against the baseline it was given for.
    public DateTimeOffset BaselineScannedAt { get; }

    public ChangeApproval(
        string changeKey,
        string title,
        string reason,
        string approvedBy,
        DateTimeOffset approvedOn,
        DateTimeOffset baselineScannedAt
    )
    {
        ChangeKey = changeKey;
        Title = title;
        Reason = reason;
        ApprovedBy = approvedBy;
        ApprovedOn = approvedOn;
        BaselineScannedAt = baselineScannedAt;
    }
}

public class TrustedCARequest
{
    public string Certificate { get; }

    public TrustedCARequest(string certificate)
    {
        Certificate = certificate;
    }
}

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true
)]
[JsonSerializable(typeof(MonitorStatus))]
[JsonSerializable(typeof(BaselineRecord))]
[JsonSerializable(typeof(BaselineRequest))]
[JsonSerializable(typeof(ApprovalRequest))]
[JsonSerializable(typeof(ChangeApproval))]
[JsonSerializable(typeof(TrustedCARequest))]
[JsonSerializable(typeof(List<ChangeApproval>))]
[JsonSerializable(typeof(List<string>))]
public partial class MonitorJsonContext : JsonSerializerContext { }
