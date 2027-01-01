namespace EZCloudMap.Monitoring;

/// A record that EZCloudMap did not store this way, such as one that isn't encrypted.
public class UntrustedRecordException : Exception
{
    public UntrustedRecordException(string message)
        : base(message) { }

    public UntrustedRecordException(string message, Exception innerException)
        : base(message, innerException) { }
}
