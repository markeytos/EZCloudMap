using System.CommandLine;
using Azure.Identity;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Cli;

public static class ScanCommand
{
    public static Command Create()
    {
        Option<FileInfo> outputOption = new("--out")
        {
            Description = "The snapshot file to write.",
            DefaultValueFactory = _ => new FileInfo("snapshot.json"),
        };
        Option<string> cloudOption = SharedOptions.CreateCloud();
        Option<string?> tenantOption = new("--tenant")
        {
            Description = "The tenant to scan. Uses the one you are signed in to if left out.",
        };
        Option<bool> redactOption = new("--redact")
        {
            Description = "Replace names, IDs, addresses and certificates before writing the file.",
        };
        Command command = new("scan", "Read the tenant and write a snapshot file.");
        command.Options.Add(outputOption);
        command.Options.Add(cloudOption);
        command.Options.Add(tenantOption);
        command.Options.Add(redactOption);
        command.SetAction(
            (parseResult, cancellationToken) =>
                ScanAsync(
                    parseResult.GetValue(outputOption)!,
                    parseResult.GetValue(cloudOption)!,
                    parseResult.GetValue(tenantOption),
                    parseResult.GetValue(redactOption),
                    cancellationToken
                )
        );
        return command;
    }

    private static async Task<int> ScanAsync(
        FileInfo outputFile,
        string cloudName,
        string? tenantID,
        bool isRedacted,
        CancellationToken cancellationToken
    )
    {
        CloudEndpoints endpoints = CloudEndpoints.FromName(cloudName);
        DefaultAzureCredentialOptions credentialOptions = new()
        {
            AuthorityHost = endpoints.SignIn,
            TenantId = tenantID,
        };
        using HttpClient httpClient = new();
        AzureReader reader = new(
            httpClient,
            new CachedCredential(new DefaultAzureCredential(credentialOptions)),
            endpoints
        );
        Snapshot snapshot;
        try
        {
            snapshot = await new TenantScanner(reader, TimeProvider.System).ScanAsync(
                Console.Error.WriteLine,
                cancellationToken
            );
        }
        catch (AuthenticationFailedException ex)
        {
            Console.Error.WriteLine($"Could not sign in. Run 'az login' first. {ex.Message}");
            return 1;
        }
        if (isRedacted)
        {
            snapshot = new SnapshotRedactor().Redact(snapshot);
        }
        await File.WriteAllBytesAsync(
            outputFile.FullName,
            SnapshotSerializer.Serialize(snapshot),
            cancellationToken
        );
        Console.WriteLine($"{snapshot.TenantName}: {snapshot.Nodes.Count} items, {snapshot.Edges.Count} links");
        foreach (ScanCoverage coverage in snapshot.Coverage)
        {
            Console.WriteLine($"  {coverage.State, -9} {coverage.Area}  {coverage.Detail}");
        }
        Console.WriteLine($"Wrote {outputFile.FullName}. It describes your security setup, so store it safely.");
        return 0;
    }
}
