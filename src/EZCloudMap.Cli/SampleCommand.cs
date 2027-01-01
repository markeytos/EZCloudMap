using System.CommandLine;
using EZCloudMap.Core.Samples;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Cli;

public static class SampleCommand
{
    public static Command Create()
    {
        Option<DirectoryInfo> folderOption = new("--out")
        {
            Description = "The folder to write to.",
            DefaultValueFactory = _ => new DirectoryInfo("."),
        };
        Command command = new("sample", "Write two snapshots and a CA of a made-up tenant, to try things out.");
        command.Options.Add(folderOption);
        command.SetAction(
            async (parseResult, cancellationToken) =>
            {
                DirectoryInfo folder = parseResult.GetValue(folderOption)!;
                folder.Create();
                SampleTenant sample = new();
                await File.WriteAllBytesAsync(
                    Path.Combine(folder.FullName, "sample-baseline.json"),
                    SnapshotSerializer.Serialize(sample.Baseline),
                    cancellationToken
                );
                await File.WriteAllBytesAsync(
                    Path.Combine(folder.FullName, "sample-current.json"),
                    SnapshotSerializer.Serialize(sample.Current),
                    cancellationToken
                );
                await File.WriteAllBytesAsync(
                    Path.Combine(folder.FullName, "sample-ca.cer"),
                    sample.TrustedCAs[0],
                    cancellationToken
                );
                Console.WriteLine($"Wrote the sample tenant to {folder.FullName}");
                return 0;
            }
        );
        return command;
    }
}
