namespace EZCloudMap.Monitoring;

/// The request can't be done as asked. The message is safe to show to the user.
public class MonitorRequestException : Exception
{
    public MonitorRequestException(string message)
        : base(message) { }
}
