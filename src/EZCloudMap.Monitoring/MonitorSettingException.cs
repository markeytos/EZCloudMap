namespace EZCloudMap.Monitoring;

/// A setting EZCloudMap can't start with. The message is safe to show as it is.
public class MonitorSettingException : Exception
{
    public MonitorSettingException(string message)
        : base(message) { }
}
