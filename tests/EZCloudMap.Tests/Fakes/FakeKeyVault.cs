using System.Security.Cryptography;
using Azure;
using Azure.Core.Cryptography;

namespace EZCloudMap.Tests.Fakes;

/// One key with versions, which wraps with real RSA like Key Vault does.
public class FakeKeyVault : IKeyEncryptionKeyResolver
{
    public const string KeyURL = "https://ezvault.vault.azure.net/keys/records";

    private readonly Dictionary<string, RSA> _versions = [];
    private string _currentVersion = "";

    public bool CanReadKey { get; set; } = true;
    public List<string> AskedKeyIDs { get; } = [];

    public FakeKeyVault()
    {
        Rotate();
    }

    public void Rotate()
    {
        _currentVersion = $"v{_versions.Count + 1}";
        _versions[_currentVersion] = RSA.Create(2048);
    }

    public void Delete(string version)
    {
        _versions.Remove(version);
    }

    public IKeyEncryptionKey Resolve(string keyId, CancellationToken cancellationToken = default)
    {
        AskedKeyIDs.Add(keyId);
        if (!CanReadKey)
        {
            // The real resolver goes on with the address it was given, without a version.
            return new FakeKey(keyId, _versions[_currentVersion]);
        }
        string version = keyId == KeyURL ? _currentVersion : keyId.Split('/').Last();
        return _versions.TryGetValue(version, out RSA? key)
            ? new FakeKey($"{KeyURL}/{version}", key)
            : throw new RequestFailedException(404, "Key not found", "KeyNotFound", null);
    }

    public Task<IKeyEncryptionKey> ResolveAsync(string keyId, CancellationToken cancellationToken = default)
    {
        return Task.FromResult(Resolve(keyId, cancellationToken));
    }

    private class FakeKey : IKeyEncryptionKey
    {
        private readonly RSA _key;

        public string KeyId { get; }

        public FakeKey(string keyID, RSA key)
        {
            KeyId = keyID;
            _key = key;
        }

        public byte[] WrapKey(string algorithm, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
        {
            Assert.AreEqual("RSA-OAEP-256", algorithm);
            return _key.Encrypt(key.Span, RSAEncryptionPadding.OaepSHA256);
        }

        public byte[] UnwrapKey(string algorithm, ReadOnlyMemory<byte> encryptedKey, CancellationToken cancellationToken = default)
        {
            Assert.AreEqual("RSA-OAEP-256", algorithm);
            return _key.Decrypt(encryptedKey.Span, RSAEncryptionPadding.OaepSHA256);
        }

        public Task<byte[]> WrapKeyAsync(string algorithm, ReadOnlyMemory<byte> key, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(WrapKey(algorithm, key, cancellationToken));
        }

        public Task<byte[]> UnwrapKeyAsync(string algorithm, ReadOnlyMemory<byte> encryptedKey, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(UnwrapKey(algorithm, encryptedKey, cancellationToken));
        }
    }
}
