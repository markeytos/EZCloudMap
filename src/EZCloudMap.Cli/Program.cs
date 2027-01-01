using System.CommandLine;
using EZCloudMap.Cli;

Console.OutputEncoding = System.Text.Encoding.UTF8;
RootCommand rootCommand = new("Maps who can access what in an Azure tenant. It only reads.");
rootCommand.Subcommands.Add(ScanCommand.Create());
rootCommand.Subcommands.Add(ReportCommand.Create());
rootCommand.Subcommands.Add(ThreatModelCommand.Create());
rootCommand.Subcommands.Add(MonitorCommand.Create());
rootCommand.Subcommands.Add(SampleCommand.Create());
return await rootCommand.Parse(args).InvokeAsync();
