using System.CommandLine;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;
using EZCloudMap.Core.Threats;

namespace EZCloudMap.Cli;

public static class ThreatModelCommand
{
    private const string MarkdownFormat = "markdown";
    private const string ThreatDragonFormat = "threat-dragon";

    public static Command Create()
    {
        Argument<FileInfo> snapshotArgument = new("snapshot")
        {
            Description = "The snapshot file to read.",
        };
        Option<string?> scopeOption = new("--scope")
        {
            Description = "The name or ID of a subscription or resource group. Lists them if left out.",
        };
        Option<string> formatOption = new("--format")
        {
            Description = "markdown (with a Mermaid diagram) or threat-dragon.",
            DefaultValueFactory = _ => MarkdownFormat,
        };
        formatOption.AcceptOnlyFromAmong(MarkdownFormat, ThreatDragonFormat);
        Option<FileInfo?> outputOption = new("--out")
        {
            Description = "The file to write. Prints to the screen if left out.",
        };
        Option<FileInfo[]> trustedOption = SharedOptions.CreateTrustedCA();
        Command command = new("threat-model", "Draw a data flow diagram and list its threats.");
        command.Arguments.Add(snapshotArgument);
        command.Options.Add(scopeOption);
        command.Options.Add(formatOption);
        command.Options.Add(outputOption);
        command.Options.Add(trustedOption);
        command.SetAction(
            (parseResult, cancellationToken) =>
                WriteAsync(
                    parseResult.GetValue(snapshotArgument)!,
                    parseResult.GetValue(scopeOption),
                    parseResult.GetValue(formatOption)!,
                    parseResult.GetValue(outputOption),
                    parseResult.GetValue(trustedOption) ?? [],
                    cancellationToken
                )
        );
        return command;
    }

    private static async Task<int> WriteAsync(
        FileInfo snapshotFile,
        string? scopeName,
        string format,
        FileInfo? outputFile,
        FileInfo[] trustedCAFiles,
        CancellationToken cancellationToken
    )
    {
        TenantReport report;
        try
        {
            Snapshot snapshot = await SharedOptions.ReadSnapshotAsync(snapshotFile, cancellationToken);
            report = new TenantReport(snapshot, null, SharedOptions.ReadTrustedCAs(trustedCAFiles));
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            return 1;
        }
        List<CloudNode> scopes = report.ThreatModels.GetScopes();
        List<CloudNode> matches = scopes
            .Where(scope =>
                string.Equals(scope.Name, scopeName, StringComparison.OrdinalIgnoreCase)
                || string.Equals(scope.ID, scopeName, StringComparison.OrdinalIgnoreCase)
            )
            .ToList();
        if (matches.Count != 1)
        {
            List<CloudNode> choices = matches.Count == 0 ? scopes : matches;
            Console.Error.WriteLine("Pass one of these with --scope:");
            choices.ForEach(scope => Console.Error.WriteLine($"  {scope.Name}  {scope.ID}"));
            return 1;
        }
        ThreatModel model = report.ThreatModels.Build(matches[0]);
        string content =
            format == ThreatDragonFormat ? ThreatDragonFile.Write(model) : ThreatModelMarkdown.Write(model);
        if (outputFile == null)
        {
            Console.WriteLine(content);
            return 0;
        }
        await File.WriteAllTextAsync(outputFile.FullName, content, cancellationToken);
        Console.WriteLine($"Wrote {outputFile.FullName}. It describes your security setup, so store it safely.");
        return 0;
    }
}
