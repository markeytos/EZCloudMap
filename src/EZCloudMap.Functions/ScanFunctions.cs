using EZCloudMap.Monitoring;
using Microsoft.Azure.Functions.Worker;

namespace EZCloudMap.Functions;

public class ScanFunctions
{
    public const string QueueName = "scan-requests";

    private readonly MonitorManager _monitorManager;

    public ScanFunctions(MonitorManager monitorManager)
    {
        _monitorManager = monitorManager;
    }

    [Function("ScanOnSchedule")]
    public Task ScanOnScheduleAsync(
        [TimerTrigger("%ScanSchedule%", RunOnStartup = false, UseMonitor = true)] TimerInfo timer,
        CancellationToken cancellationToken
    )
    {
        return _monitorManager.RunAsync(cancellationToken);
    }

    [Function("ScanOnRequest")]
    public Task ScanOnRequestAsync(
        [QueueTrigger(QueueName)] string requestedBy,
        CancellationToken cancellationToken
    )
    {
        return _monitorManager.RunAsync(cancellationToken);
    }
}
