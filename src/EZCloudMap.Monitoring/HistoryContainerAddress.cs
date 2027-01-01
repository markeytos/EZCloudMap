namespace EZCloudMap.Monitoring;

public class HistoryContainerAddress
{
    public Uri Url { get; }
    public string StorageAccount { get; }
    public string Container { get; }

    private HistoryContainerAddress(Uri url, string storageAccount, string container)
    {
        Url = url;
        StorageAccount = storageAccount;
        Container = container;
    }

    public static HistoryContainerAddress FromText(string? urlText)
    {
        bool isUrl = Uri.TryCreate(urlText?.Trim().TrimEnd('/'), UriKind.Absolute, out Uri? url);
        string[] segments = isUrl ? url!.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries) : [];
        // A query would be a shared access signature, which has no place in settings or logs.
        bool isContainerUrl =
            isUrl && url!.Scheme == Uri.UriSchemeHttps && url.Query == "" && segments.Length == 1;
        if (!isContainerUrl)
        {
            throw new MonitorSettingException(
                "The container must look like https://mystorage.blob.core.windows.net/history, with nothing after the container name."
            );
        }
        return new HistoryContainerAddress(url!, url!.Host.Split('.')[0], segments[0]);
    }
}
