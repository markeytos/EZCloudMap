using System.CommandLine;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Cli;

public static class SharedOptions
{
    public static Option<string> CreateCloud()
    {
        Option<string> cloudOption = new("--cloud")
        {
            Description = "public or usgov.",
            DefaultValueFactory = _ => CloudEndpoints.PublicCloud,
        };
        cloudOption.AcceptOnlyFromAmong(CloudEndpoints.PublicCloud, CloudEndpoints.USGovCloud);
        return cloudOption;
    }

    public static Option<FileInfo[]> CreateTrustedCA()
    {
        return new Option<FileInfo[]>("--trust-ca")
        {
            Description = "A CA certificate file (.cer or .pem) you trust. Can be repeated.",
            AllowMultipleArgumentsPerToken = true,
        };
    }

    public static List<byte[]> ReadTrustedCAs(FileInfo[] trustedCAFiles)
    {
        return trustedCAFiles.Select(trustedCAFile => File.ReadAllBytes(trustedCAFile.FullName)).ToList();
    }

    public static async Task<Snapshot> ReadSnapshotAsync(
        FileInfo snapshotFile,
        CancellationToken cancellationToken
    )
    {
        using FileStream snapshotStream = snapshotFile.OpenRead();
        return await SnapshotSerializer.DeserializeAsync(snapshotStream, cancellationToken);
    }
}
