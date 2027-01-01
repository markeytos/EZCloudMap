using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Core.Cryptography;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Monitoring;

/// Encrypts every record before it leaves the app, so a read role on the storage shows nothing. Each
/// record gets its own AES-256-GCM key from the storage library, wrapped by a key in Key Vault.
public class BlobMonitorStore : IMonitorStore
{
    private const string EncryptionMetadata = "encryptiondata";
    private const string EncryptionProtocol = "2.0";

    // What Key Vault answers when the wrapped key in a record is not one it wrapped.
    private const string WrongWrappedKey = "BadParameter";
    private const byte EndOfName = (byte)'\n';

    private readonly BlobContainerClient _container;
    private readonly HistoryKeyResolver _keyResolver;

    public BlobMonitorStore(BlobContainerClient container, HistoryKeyResolver keyResolver)
    {
        _container = container;
        _keyResolver = keyResolver;
    }

    public async Task<List<string>> ListNamesAsync(string prefix, CancellationToken cancellationToken)
    {
        List<string> names = [];
        GetBlobsOptions options = new() { Prefix = prefix };
        await foreach (BlobItem blob in _container.GetBlobsAsync(options, cancellationToken))
        {
            names.Add(blob.Name);
        }
        return names;
    }

    public async Task<byte[]> ReadAsync(string name, CancellationToken cancellationToken)
    {
        BlobDownloadResult download;
        try
        {
            download = await GetBlob(name, currentKey: null).DownloadContentAsync(cancellationToken);
        }
        // The library throws any of these for encryption details that someone made up. A failed
        // connection or a missing permission is none of them, and stops the run.
        catch (Exception ex)
            when (ex
                    is CryptographicException
                        or JsonException
                        or FormatException
                        or ArgumentException
                        or InvalidOperationException
                        or NotSupportedException
                        or KeyNotFoundException
                        or NullReferenceException
                        or RequestFailedException { ErrorCode: WrongWrappedKey }
            )
        {
            throw new UntrustedRecordException("It can’t be decrypted, so it is damaged or was changed.", ex);
        }
        catch (RequestFailedException ex) when (ex.ErrorCode == BlobErrorCode.BlobNotFound)
        {
            throw new UntrustedRecordException("It is missing.", ex);
        }
        // The library returns a record without encryption details as it is, and still opens the old
        // version 1, which can be changed without anyone noticing.
        if (!IsEncryptedByUs(download.Details.Metadata))
        {
            throw new UntrustedRecordException("It is not encrypted the way EZCloudMap does it.");
        }
        byte[] sealedContent = download.Content.ToArray();
        byte[] expectedStart = [.. Encoding.UTF8.GetBytes(name), EndOfName];
        if (!sealedContent.AsSpan().StartsWith(expectedStart))
        {
            throw new UntrustedRecordException("It is a copy of a record with another name.");
        }
        return sealedContent[expectedStart.Length..];
    }

    public async Task CreateAsync(string name, byte[] content, CancellationToken cancellationToken)
    {
        IKeyEncryptionKey currentKey = await _keyResolver.GetCurrentKeyAsync(cancellationToken);
        // The name goes inside, so that an old record can't come back as a newer one by copying it.
        byte[] sealedContent = [.. Encoding.UTF8.GetBytes(name), EndOfName, .. content];
        BlobUploadOptions options = new()
        {
            Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All },
        };
        try
        {
            await GetBlob(name, currentKey)
                .UploadAsync(new BinaryData(sealedContent), options, cancellationToken);
        }
        catch (RequestFailedException ex)
            when (ex.ErrorCode == BlobErrorCode.BlobAlreadyExists
                || ex.ErrorCode == BlobErrorCode.BlobImmutableDueToPolicy
            )
        {
            // Someone else wrote the same record first. It holds the same content.
        }
    }

    private BlobClient GetBlob(string name, IKeyEncryptionKey? currentKey)
    {
        ClientSideEncryptionOptions encryption = new(ClientSideEncryptionVersion.V2_0)
        {
            KeyEncryptionKey = currentKey,
            KeyResolver = _keyResolver,
            KeyWrapAlgorithm = KeyWrapAlgorithm.RsaOaep256.ToString(),
        };
        return _container.GetBlobClient(name).WithClientSideEncryptionOptions(encryption);
    }

    private static bool IsEncryptedByUs(IDictionary<string, string> metadata)
    {
        string? details = metadata
            .FirstOrDefault(entry =>
                string.Equals(entry.Key, EncryptionMetadata, StringComparison.OrdinalIgnoreCase)
            )
            .Value;
        if (details == null)
        {
            return false;
        }
        using JsonDocument document = JsonDocument.Parse(details);
        return document.RootElement.GetText("EncryptionAgent.Protocol") == EncryptionProtocol;
    }
}
