using System.CommandLine;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Storage.Blobs;
using EZCloudMap.Core.Services;
using EZCloudMap.Monitoring;
using Microsoft.Extensions.Logging;

namespace EZCloudMap.Cli;

public static class MonitorCommand
{
    public static Command Create()
    {
        Option<string> containerOption = new("--container")
        {
            Description = "The blob container that keeps the history, as a URL.",
            Required = true,
        };
        Option<string> encryptionKeyOption = new("--encryption-key")
        {
            Description = "The Key Vault key that encrypts the history, as a URL without a version.",
            Required = true,
        };
        Option<string> cloudOption = SharedOptions.CreateCloud();
        Command command = new(
            "monitor",
            "Scan once, log what changed since the baseline, and store the scan. Run it on a schedule."
        );
        command.Options.Add(containerOption);
        command.Options.Add(encryptionKeyOption);
        command.Options.Add(cloudOption);
        command.SetAction(
            (parseResult, cancellationToken) =>
                MonitorAsync(
                    parseResult.GetValue(containerOption)!,
                    parseResult.GetValue(encryptionKeyOption)!,
                    parseResult.GetValue(cloudOption)!,
                    cancellationToken
                )
        );
        return command;
    }

    private static async Task<int> MonitorAsync(
        string containerUrl,
        string encryptionKeyUrl,
        string cloudName,
        CancellationToken cancellationToken
    )
    {
        try
        {
            HistoryContainerAddress containerAddress = HistoryContainerAddress.FromText(containerUrl);
            EncryptionKeyAddress encryptionKey = EncryptionKeyAddress.FromText(encryptionKeyUrl);
            CloudEndpoints endpoints = CloudEndpoints.FromName(cloudName);
            CachedCredential credential = new(
                new DefaultAzureCredential(
                    new DefaultAzureCredentialOptions { AuthorityHost = endpoints.SignIn }
                )
            );
            using HttpClient httpClient = new();
            using ILoggerFactory loggerFactory = LoggerFactory.Create(logging =>
                logging.AddJsonConsole()
            );
            AzureReader reader = new(httpClient, credential, endpoints);
            BlobContainerClient container = new(containerAddress.Url, credential);
            MonitorManager monitorManager = new(
                new BlobMonitorStore(
                    container,
                    new HistoryKeyResolver(encryptionKey, new KeyResolver(credential))
                ),
                new BlobRunLock(container),
                reader,
                new ChangeActorFinder(reader, TimeProvider.System),
                new StorageAccessChecker(
                    containerAddress,
                    encryptionKey,
                    new TokenOwnIdentity(credential, endpoints, appName: null)
                ),
                new PortalAccessChecker(reader, TimeProvider.System, siteName: null),
                TimeProvider.System,
                loggerFactory.CreateLogger<MonitorManager>()
            );
            await monitorManager.RunAsync(cancellationToken);
            return 0;
        }
        catch (Exception ex)
            when (ex
                    is MonitorSettingException
                        or UntrustedRecordException
                        or AuthenticationFailedException
                        or RequestFailedException
                        or HttpRequestException
                        or TimeoutException
                        or AggregateException
            )
        {
            // After its last retry, the Azure library wraps the same error once for every try.
            Exception error = ex is AggregateException { InnerException: not null } ? ex.InnerException : ex;
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
