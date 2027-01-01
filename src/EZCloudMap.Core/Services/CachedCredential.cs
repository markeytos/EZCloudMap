using System.Collections.Concurrent;
using Azure.Core;

namespace EZCloudMap.Core.Services;

/// The Azure CLI credential starts a process for every token, and a scan makes thousands of calls.
public class CachedCredential : TokenCredential
{
    private static readonly TimeSpan RenewBefore = TimeSpan.FromMinutes(5);

    private readonly TokenCredential _innerCredential;
    private readonly ConcurrentDictionary<string, AccessToken> _tokens = new();
    private readonly SemaphoreSlim _renewLock = new(1);

    public CachedCredential(TokenCredential innerCredential)
    {
        _innerCredential = innerCredential;
    }

    public override AccessToken GetToken(
        TokenRequestContext requestContext,
        CancellationToken cancellationToken
    )
    {
        return GetTokenAsync(requestContext, cancellationToken).AsTask().GetAwaiter().GetResult();
    }

    public override async ValueTask<AccessToken> GetTokenAsync(
        TokenRequestContext requestContext,
        CancellationToken cancellationToken
    )
    {
        string scope = string.Join(' ', requestContext.Scopes);
        if (TryGetFreshToken(scope, out AccessToken freshToken))
        {
            return freshToken;
        }
        await _renewLock.WaitAsync(cancellationToken);
        try
        {
            if (TryGetFreshToken(scope, out AccessToken renewedToken))
            {
                return renewedToken;
            }
            AccessToken newToken = await _innerCredential.GetTokenAsync(
                requestContext,
                cancellationToken
            );
            _tokens[scope] = newToken;
            return newToken;
        }
        finally
        {
            _renewLock.Release();
        }
    }

    private bool TryGetFreshToken(string scope, out AccessToken token)
    {
        return _tokens.TryGetValue(scope, out token)
            && token.ExpiresOn > DateTimeOffset.UtcNow.Add(RenewBefore);
    }
}
