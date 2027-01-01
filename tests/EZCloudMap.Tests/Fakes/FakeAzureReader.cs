using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Tests.Fakes;

/// Answers with the JSON given for the first matching piece of a path or query, and with nothing otherwise.
public class FakeAzureReader : IAzureReader
{
    private readonly Dictionary<string, string> _answers = [];
    private readonly Dictionary<string, HttpStatusCode> _failures = [];

    /// Every path and query that was asked for.
    public ConcurrentBag<string> Requests { get; } = [];

    public FakeAzureReader Answer(string pathPart, string json)
    {
        _answers[pathPart] = json;
        return this;
    }

    public FakeAzureReader Fail(string pathPart, HttpStatusCode statusCode)
    {
        _failures[pathPart] = statusCode;
        return this;
    }

    public FakeAzureReader StopFailing()
    {
        _failures.Clear();
        return this;
    }

    public Task<List<JsonElement>> SearchResourceGraphAsync(string query, CancellationToken cancellationToken)
    {
        return FindAsync(query);
    }

    public Task<List<JsonElement>> ListResourceManagerAsync(string path, CancellationToken cancellationToken)
    {
        return FindAsync(path);
    }

    public Task<List<JsonElement>> ListGraphAsync(string path, CancellationToken cancellationToken)
    {
        return FindAsync(path);
    }

    public async Task<List<JsonElement>> GetDirectoryObjectsAsync(
        List<string> objectIDs,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> directoryObjects = await FindAsync("getByIds");
        return directoryObjects
            .Where(directoryObject => objectIDs.Contains(directoryObject.GetProperty("id").GetString()!))
            .ToList();
    }

    public Task<List<JsonElement>> QueryLogsAsync(
        string workspaceCustomerID,
        string query,
        CancellationToken cancellationToken
    )
    {
        return FindAsync("logs:" + workspaceCustomerID);
    }

    private Task<List<JsonElement>> FindAsync(string path)
    {
        Requests.Add(path);
        foreach (KeyValuePair<string, HttpStatusCode> failure in _failures)
        {
            if (path.Contains(failure.Key))
            {
                throw new AzureReadException(failure.Value, $"{failure.Key} answered {(int)failure.Value}");
            }
        }
        string json = _answers.FirstOrDefault(answer => path.Contains(answer.Key)).Value ?? "[]";
        using JsonDocument document = JsonDocument.Parse(json);
        return Task.FromResult(document.RootElement.Clone().EnumerateArray().ToList());
    }
}
