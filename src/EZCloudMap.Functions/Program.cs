using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Keys.Cryptography;
using Azure.Storage.Blobs;
using Azure.Storage.Queues;
using EZCloudMap.Core.Services;
using EZCloudMap.Functions;
using EZCloudMap.Monitoring;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

FunctionsApplicationBuilder builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

string identityClientID = GetRequired("IdentityClientId");
string storageAccount = GetRequired("AzureWebJobsStorage__accountName");
string storageSuffix = builder.Configuration["StorageSuffix"] ?? "core.windows.net";
// The host needs full rights on its own account, which would let the app remove the policy that
// protects the history. So the history can live in an account where it has fewer.
string? historyAccountSetting = builder.Configuration["HistoryStorageAccountName"];
string historyAccount = string.IsNullOrWhiteSpace(historyAccountSetting) ? storageAccount : historyAccountSetting;
HistoryContainerAddress containerAddress = HistoryContainerAddress.FromText(
    $"https://{historyAccount}.blob.{storageSuffix}/{SiteFunctions.HistoryContainer}"
);
// Throws without a key, so the app never starts in a state where it would store readable records.
EncryptionKeyAddress encryptionKey = EncryptionKeyAddress.FromText(
    builder.Configuration["EncryptionKeyUrl"]
);
CloudEndpoints endpoints = CloudEndpoints.FromName(builder.Configuration["AzureCloud"]);
TokenCredential credential = new CachedCredential(
    new ManagedIdentityCredential(ManagedIdentityId.FromUserAssignedClientId(identityClientID))
);

string? siteName = builder.Configuration["WEBSITE_SITE_NAME"];
BlobContainerClient container = new(containerAddress.Url, credential);

builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddHttpClient();
builder.Services.AddSingleton<IAzureReader>(services => new AzureReader(
    services.GetRequiredService<IHttpClientFactory>().CreateClient(),
    credential,
    endpoints
));
builder.Services.AddSingleton<IMonitorStore>(_ => new BlobMonitorStore(
    container,
    new HistoryKeyResolver(encryptionKey, new KeyResolver(credential))
));
builder.Services.AddSingleton<IRunLock>(_ => new BlobRunLock(container));
builder.Services.AddSingleton<IChangeActorFinder, ChangeActorFinder>();
builder.Services.AddSingleton(services => new PortalAccessChecker(
    services.GetRequiredService<IAzureReader>(),
    TimeProvider.System,
    siteName
));
builder.Services.AddSingleton(_ => new StorageAccessChecker(
    containerAddress,
    encryptionKey,
    new TokenOwnIdentity(credential, endpoints, siteName)
));
builder.Services.AddSingleton(_ => new QueueClient(
    new Uri($"https://{storageAccount}.queue.{storageSuffix}/{ScanFunctions.QueueName}"),
    credential,
    new QueueClientOptions { MessageEncoding = QueueMessageEncoding.Base64 }
));
builder.Services.AddSingleton<MonitorManager>();
builder.Build().Run();

string GetRequired(string settingName)
{
    return builder.Configuration[settingName]
        ?? builder.Configuration[settingName.Replace("__", ":")]
        ?? throw new InvalidOperationException($"The app setting {settingName} is missing.");
}
