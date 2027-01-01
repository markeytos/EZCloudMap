using Azure;
using Azure.Core.Cryptography;

namespace EZCloudMap.Monitoring;

/// Each stored record names the key that opens it. Someone who can write to the storage could name
/// their own key there, so only versions of the configured key are ever asked for.
public class HistoryKeyResolver : IKeyEncryptionKeyResolver
{
    private const string MissingVersion = "The version of the key it was encrypted with does not exist.";

    private readonly EncryptionKeyAddress _address;
    private readonly IKeyEncryptionKeyResolver _vaultResolver;

    public HistoryKeyResolver(EncryptionKeyAddress address, IKeyEncryptionKeyResolver vaultResolver)
    {
        _address = address;
        _vaultResolver = vaultResolver;
    }

    public async Task<IKeyEncryptionKey> GetCurrentKeyAsync(CancellationToken cancellationToken)
    {
        IKeyEncryptionKey currentKey = await _vaultResolver.ResolveAsync(
            _address.Url.ToString(),
            cancellationToken
        );
        // Without the version on the record, it could not be opened anymore after a key rotation.
        if (!_address.IsVersionOfThisKey(currentKey.KeyId))
        {
            throw new MonitorSettingException(
                $"EZCloudMap can’t read the key {_address.Key} in {_address.Vault}. Give its identity the role Key Vault Crypto Service Encryption User on that key."
            );
        }
        return currentKey;
    }

    public IKeyEncryptionKey Resolve(string keyId, CancellationToken cancellationToken = default)
    {
        RefuseOtherKeys(keyId);
        try
        {
            return _vaultResolver.Resolve(keyId, cancellationToken);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            throw new UntrustedRecordException(MissingVersion, ex);
        }
    }

    public async Task<IKeyEncryptionKey> ResolveAsync(
        string keyId,
        CancellationToken cancellationToken = default
    )
    {
        RefuseOtherKeys(keyId);
        try
        {
            return await _vaultResolver.ResolveAsync(keyId, cancellationToken);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            throw new UntrustedRecordException(MissingVersion, ex);
        }
    }

    private void RefuseOtherKeys(string keyID)
    {
        if (!_address.IsVersionOfThisKey(keyID))
        {
            throw new UntrustedRecordException("It was encrypted with a key that is not EZCloudMap’s.");
        }
    }
}
