namespace EZCloudMap.Monitoring;

/// The Key Vault key that protects the history. It has no version, so that new records always use
/// the newest one.
public class EncryptionKeyAddress
{
    public Uri Url { get; }
    public string Vault { get; }
    public string Key { get; }

    private EncryptionKeyAddress(Uri url, string vault, string key)
    {
        Url = url;
        Vault = vault;
        Key = key;
    }

    public static EncryptionKeyAddress FromText(string? urlText)
    {
        if (string.IsNullOrWhiteSpace(urlText))
        {
            throw new MonitorSettingException(
                "EZCloudMap needs a Key Vault key to encrypt its history. Set EncryptionKeyUrl, or --encryption-key on the command line."
            );
        }
        bool isUrl = Uri.TryCreate(urlText.Trim().TrimEnd('/'), UriKind.Absolute, out Uri? url);
        string[] segments = isUrl ? url!.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries) : [];
        bool isKeyUrl =
            isUrl && url!.Scheme == Uri.UriSchemeHttps && url.Query == "" && segments is ["keys", _];
        if (!isKeyUrl)
        {
            throw new MonitorSettingException(
                "The encryption key must look like https://my-vault.vault.azure.net/keys/my-key, without a version."
            );
        }
        return new EncryptionKeyAddress(url!, url!.Host.Split('.')[0], segments[1]);
    }

    public bool IsVersionOfThisKey(string? keyID)
    {
        bool isUrl = Uri.TryCreate(keyID, UriKind.Absolute, out Uri? url);
        return isUrl
            && url!.Scheme == Uri.UriSchemeHttps
            && url.Authority == Url.Authority
            && url.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries)
                is ["keys", string keyName, _]
            && string.Equals(keyName, Key, StringComparison.OrdinalIgnoreCase);
    }
}
