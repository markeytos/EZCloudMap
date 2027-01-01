using System.Net;

namespace EZCloudMap.Core.Services;

public class AzureReadException : Exception
{
    public HttpStatusCode StatusCode { get; }

    public AzureReadException(HttpStatusCode statusCode, string message)
        : base(message)
    {
        StatusCode = statusCode;
    }

    public bool IsDenied
    {
        get { return StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized; }
    }
}
