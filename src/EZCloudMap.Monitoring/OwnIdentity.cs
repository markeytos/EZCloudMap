using System.Buffers.Text;
using System.Text.Json;
using Azure.Core;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Monitoring;

public interface IOwnIdentity
{
    /// The name of the app in Azure, or null when it doesn't run as one.
    string? AppName { get; }

    /// The object ID EZCloudMap runs as, or null if it can't be told.
    Task<string?> GetObjectIDAsync(CancellationToken cancellationToken);
}

public class TokenOwnIdentity : IOwnIdentity
{
    private readonly TokenCredential _credential;
    private readonly CloudEndpoints _endpoints;

    public string? AppName { get; }

    public TokenOwnIdentity(TokenCredential credential, CloudEndpoints endpoints, string? appName)
    {
        AppName = appName;
        _credential = credential;
        _endpoints = endpoints;
    }

    public async Task<string?> GetObjectIDAsync(CancellationToken cancellationToken)
    {
        AccessToken token = await _credential.GetTokenAsync(
            new TokenRequestContext([new Uri(_endpoints.ResourceManager, "/.default").ToString()]),
            cancellationToken
        );
        // Only names who we are. Nothing is allowed or refused because of it.
        string[] tokenParts = token.Token.Split('.');
        if (tokenParts.Length != 3)
        {
            return null;
        }
        try
        {
            using JsonDocument claims = JsonDocument.Parse(Base64Url.DecodeFromChars(tokenParts[1]));
            return claims.RootElement.GetText("oid");
        }
        catch (Exception ex) when (ex is FormatException or JsonException)
        {
            return null;
        }
    }
}
