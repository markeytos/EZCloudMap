namespace EZCloudMap.Core.Services;

public class CloudEndpoints
{
    public const string PublicCloud = "public";
    public const string USGovCloud = "usgov";

    public Uri ResourceManager { get; }
    public Uri Graph { get; }
    public Uri LogAnalytics { get; }
    public Uri SignIn { get; }

    public CloudEndpoints(string resourceManager, string graph, string logAnalytics, string signIn)
    {
        ResourceManager = new Uri(resourceManager);
        Graph = new Uri(graph);
        LogAnalytics = new Uri(logAnalytics);
        SignIn = new Uri(signIn);
    }

    public static CloudEndpoints FromName(string? cloudName)
    {
        switch (cloudName?.ToLowerInvariant())
        {
            case null:
            case "":
            case PublicCloud:
                return new CloudEndpoints(
                    "https://management.azure.com",
                    "https://graph.microsoft.com",
                    "https://api.loganalytics.io",
                    "https://login.microsoftonline.com"
                );
            case USGovCloud:
                return new CloudEndpoints(
                    "https://management.usgovcloudapi.net",
                    "https://graph.microsoft.us",
                    "https://api.loganalytics.us",
                    "https://login.microsoftonline.us"
                );
            default:
                throw new ArgumentException("Cloud must be 'public' or 'usgov'.", nameof(cloudName));
        }
    }
}
