using System.Text.Json;

namespace EZCloudMap.Core.Services;

/// Every call here only reads. Nothing in EZCloudMap can change a tenant.
public interface IAzureReader
{
    Task<List<JsonElement>> SearchResourceGraphAsync(string query, CancellationToken cancellationToken);
    Task<List<JsonElement>> ListResourceManagerAsync(string path, CancellationToken cancellationToken);
    Task<List<JsonElement>> ListGraphAsync(string path, CancellationToken cancellationToken);
    Task<List<JsonElement>> GetDirectoryObjectsAsync(
        List<string> objectIDs,
        CancellationToken cancellationToken
    );
    Task<List<JsonElement>> QueryLogsAsync(
        string workspaceCustomerID,
        string query,
        CancellationToken cancellationToken
    );
}
