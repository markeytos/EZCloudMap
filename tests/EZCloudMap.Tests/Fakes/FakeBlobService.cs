using System.Net;
using System.Text;
using Azure.Core.Pipeline;
using Azure.Storage.Blobs;

namespace EZCloudMap.Tests.Fakes;

/// Just enough of Azure's blob service for the real storage library to talk to.
public class FakeBlobService : HttpMessageHandler
{
    public const string ContainerURL = "https://ezstore.blob.core.windows.net/history";

    public SortedDictionary<string, byte[]> Contents { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, Dictionary<string, string>> Metadata { get; } = [];
    public string? LeaseID { get; private set; }

    public BlobContainerClient CreateContainer()
    {
        BlobClientOptions options = new() { Transport = new HttpClientTransport(this) };
        options.Retry.MaxRetries = 0;
        return new BlobContainerClient(new Uri(ContainerURL), options);
    }

    public void Copy(string fromName, string toName)
    {
        Contents[toName] = Contents[fromName];
        Metadata[toName] = Metadata[fromName];
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        string query = request.RequestUri!.Query;
        if (query.Contains("comp=lease"))
        {
            return AnswerLease(request.Headers.GetValues("x-ms-lease-action").Single());
        }
        if (query.Contains("comp=list"))
        {
            return AnswerList(System.Web.HttpUtility.ParseQueryString(query)["prefix"] ?? "");
        }
        string name = Uri.UnescapeDataString(request.RequestUri.AbsolutePath["/history/".Length..]);
        if (request.Method == HttpMethod.Put)
        {
            if (Contents.ContainsKey(name))
            {
                return Refuse(HttpStatusCode.Conflict, "BlobAlreadyExists");
            }
            Contents[name] = await request.Content!.ReadAsByteArrayAsync(cancellationToken);
            Metadata[name] = request
                .Headers.Where(header => header.Key.StartsWith("x-ms-meta-"))
                .ToDictionary(header => header.Key, header => string.Join(',', header.Value));
            return Describe(new HttpResponseMessage(HttpStatusCode.Created));
        }
        if (!Contents.TryGetValue(name, out byte[]? content))
        {
            return Refuse(HttpStatusCode.NotFound, "BlobNotFound");
        }
        HttpResponseMessage reply = Describe(
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(content) }
        );
        reply.Headers.Add("x-ms-blob-type", "BlockBlob");
        foreach (KeyValuePair<string, string> entry in Metadata.GetValueOrDefault(name, []))
        {
            reply.Headers.TryAddWithoutValidation(entry.Key, entry.Value);
        }
        return reply;
    }

    private HttpResponseMessage AnswerLease(string action)
    {
        if (action == "acquire" && LeaseID != null)
        {
            return Refuse(HttpStatusCode.Conflict, "LeaseAlreadyPresent");
        }
        LeaseID = action == "release" ? null : LeaseID ?? Guid.NewGuid().ToString();
        HttpResponseMessage reply = Describe(
            new HttpResponseMessage(action == "acquire" ? HttpStatusCode.Created : HttpStatusCode.OK)
        );
        reply.Headers.Add("x-ms-lease-id", LeaseID ?? "");
        return reply;
    }

    private HttpResponseMessage AnswerList(string prefix)
    {
        string blobs = string.Concat(
            Contents
                .Keys.Where(name => name.StartsWith(prefix, StringComparison.Ordinal))
                .Select(name => $"<Blob><Name>{name}</Name><Properties><Etag>1</Etag></Properties></Blob>")
        );
        string answer =
            $"<?xml version=\"1.0\" encoding=\"utf-8\"?><EnumerationResults><Blobs>{blobs}</Blobs><NextMarker /></EnumerationResults>";
        return Describe(
            new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(answer, Encoding.UTF8, "application/xml"),
            }
        );
    }

    private static HttpResponseMessage Refuse(HttpStatusCode statusCode, string errorCode)
    {
        string body = $"<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>{errorCode}</Code><Message>No</Message></Error>";
        HttpResponseMessage reply = new(statusCode)
        {
            Content = new StringContent(body, Encoding.UTF8, "application/xml"),
        };
        reply.Headers.Add("x-ms-error-code", errorCode);
        return reply;
    }

    private static HttpResponseMessage Describe(HttpResponseMessage reply)
    {
        reply.Headers.TryAddWithoutValidation("ETag", "\"1\"");
        reply.Headers.Add("x-ms-request-id", "1");
        reply.Content ??= new ByteArrayContent([]);
        reply.Content.Headers.LastModified = new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero);
        return reply;
    }
}
