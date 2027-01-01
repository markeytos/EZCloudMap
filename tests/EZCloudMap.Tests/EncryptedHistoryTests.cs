using System.Text;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Samples;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class EncryptedHistoryTests
{
    private readonly FakeBlobService _blobService = new();
    private readonly FakeKeyVault _keyVault = new();
    private readonly BlobMonitorStore _store;

    public EncryptedHistoryTests()
    {
        _store = CreateStore();
    }

    private BlobMonitorStore CreateStore()
    {
        HistoryKeyResolver keyResolver = new(EncryptionKeyAddress.FromText(FakeKeyVault.KeyURL), _keyVault);
        return new BlobMonitorStore(_blobService.CreateContainer(), keyResolver);
    }

    private async Task AssertRefusedAsync(string name)
    {
        await Assert.ThrowsExactlyAsync<UntrustedRecordException>(() => _store.ReadAsync(name, CancellationToken.None));
    }

    [TestMethod]
    public async Task EveryRecordIsUnreadableInStorageAndReadableThroughTheAppTest()
    {
        FakeTimeProvider clock = new(new DateTimeOffset(2026, 12, 31, 10, 0, 0, TimeSpan.Zero));
        FakeAzureReader reader = FakeTenant.Create();
        MonitorManager monitorManager = FakeMonitor.Create(
            _store, new BlobRunLock(_blobService.CreateContainer()), reader, clock, new ListLogger<MonitorManager>()
        );
        string trustedCA = Convert.ToBase64String(new SampleCertificates(clock.GetUtcNow()).TrustedCA);

        await monitorManager.RunAsync(CancellationToken.None);
        reader.Answer("/beta/groups/group2/members", "[]");
        clock.Advance(TimeSpan.FromHours(1));
        await monitorManager.RunAsync(CancellationToken.None);
        MonitorOverview status = await monitorManager.GetStatusAsync("ada", true, CancellationToken.None);
        string changeKey = status.ChangeActors.Single().ChangeKey;
        await monitorManager.ApproveChangeAsync(new ApprovalRequest(changeKey, "she moved on"), "ada", CancellationToken.None);
        await monitorManager.AddTrustedCAAsync(new TrustedCARequest(trustedCA), CancellationToken.None);

        Assert.AreEqual(clock.GetUtcNow(), status.LastScan);
        Assert.IsNotNull(await monitorManager.GetLatestScanFileAsync(CancellationToken.None));
        Assert.IsNotNull(await monitorManager.GetBaselineFileAsync(CancellationToken.None));
        Assert.AreEqual("she moved on", (await monitorManager.ReadApprovalsAsync(CancellationToken.None)).Single().Reason);
        Assert.AreEqual(trustedCA, (await monitorManager.ReadTrustedCAsAsync(CancellationToken.None)).Single());

        List<string> folders = _blobService.Contents.Keys.Select(name => name.Split('/')[0]).Distinct().ToList();
        CollectionAssert.AreEquivalent(new List<string> { "scans", "baselines", "reports", "approvals", "trusted-cas" }, folders);
        // Short names would turn up in encrypted bytes by accident, so these are long enough not to.
        List<string> readableTexts = ["ada@tiny", "user1", "group2", "she moved", "First scan", "changeKey", "scannedAt", "Keytos"];
        foreach (KeyValuePair<string, byte[]> record in _blobService.Contents)
        {
            string metadata = string.Join('\n', _blobService.Metadata[record.Key].Values);
            string stored = string.Join('\n', record.Key, metadata, Encoding.Latin1.GetString(record.Value));
            Assert.IsFalse(readableTexts.Any(stored.Contains), $"{record.Key} can be read.");
            Assert.IsFalse(record.Value is [0x1f, 0x8b, ..], $"{record.Key} can be unpacked.");
            Assert.IsGreaterThan(-1, metadata.IndexOf("AES_GCM_256", StringComparison.Ordinal));
        }
    }

    [TestMethod]
    public async Task RecordsStayReadableAfterTheKeyIsRotatedTest()
    {
        await _store.CreateAsync("scans/old", [1, 2], CancellationToken.None);
        _keyVault.Rotate();
        await _store.CreateAsync("scans/new", [3], CancellationToken.None);

        CollectionAssert.AreEqual(new byte[] { 1, 2 }, await _store.ReadAsync("scans/old", CancellationToken.None));
        CollectionAssert.AreEqual(new byte[] { 3 }, await _store.ReadAsync("scans/new", CancellationToken.None));
        Assert.Contains("/records/v1", _blobService.Metadata["scans/old"].Values.Single());
        Assert.Contains("/records/v2", _blobService.Metadata["scans/new"].Values.Single());
    }

    [TestMethod]
    public async Task CreateNeverOverwritesTest()
    {
        await _store.CreateAsync("scans/a", [1], CancellationToken.None);
        await _store.CreateAsync("scans/a", [2], CancellationToken.None);

        CollectionAssert.AreEqual(new byte[] { 1 }, await _store.ReadAsync("scans/a", CancellationToken.None));
        CollectionAssert.AreEqual(new List<string> { "scans/a" }, await _store.ListNamesAsync("scans/", CancellationToken.None));
    }

    [TestMethod]
    public async Task ReadRefusesWhatTheAppDidNotWriteTest()
    {
        await _store.CreateAsync("scans/a", [1, 2, 3], CancellationToken.None);
        _blobService.Contents["scans/plain"] = Encoding.UTF8.GetBytes("scans/plain\n{}");
        _blobService.Copy("scans/a", "scans/copied");
        _blobService.Copy("scans/a", "scans/changed");
        byte[] changed = [.. _blobService.Contents["scans/changed"]];
        changed[^1] ^= 1;
        _blobService.Contents["scans/changed"] = changed;
        _blobService.Copy("scans/a", "scans/other-key");
        _blobService.Metadata["scans/other-key"] = _blobService
            .Metadata["scans/a"].ToDictionary(entry => entry.Key, entry => entry.Value.Replace("ezvault", "eve"));
        _blobService.Copy("scans/a", "scans/old-version");
        _blobService.Metadata["scans/old-version"] = _blobService
            .Metadata["scans/a"].ToDictionary(entry => entry.Key, entry => entry.Value.Replace("\"2.0\"", "\"1.0\""));

        await AssertRefusedAsync("scans/plain");
        await AssertRefusedAsync("scans/copied");
        await AssertRefusedAsync("scans/changed");
        await AssertRefusedAsync("scans/other-key");
        await AssertRefusedAsync("scans/old-version");
        Assert.IsFalse(_keyVault.AskedKeyIDs.Any(keyID => keyID.Contains("eve")), "A record must not choose whose key is asked.");
    }

    [TestMethod]
    public async Task ReadRefusesARecordWhoseKeyIsGoneTest()
    {
        await _store.CreateAsync("scans/a", [1], CancellationToken.None);
        _keyVault.Rotate();
        _keyVault.Delete("v1");

        await AssertRefusedAsync("scans/a");
    }

    [TestMethod]
    public async Task CreateStoresNothingWithoutAKeyVersionTest()
    {
        _keyVault.CanReadKey = false;

        await Assert.ThrowsExactlyAsync<MonitorSettingException>(() => _store.CreateAsync("scans/a", [1], CancellationToken.None));
        Assert.IsEmpty(_blobService.Contents);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("")]
    [DataRow("records")]
    [DataRow("http://ezvault.vault.azure.net/keys/records")]
    [DataRow("https://ezvault.vault.azure.net/secrets/records")]
    [DataRow("https://ezvault.vault.azure.net/keys/records/0123")]
    public void EncryptionKeyAddressRefusesAnythingButAKeyTest(string? url)
    {
        Assert.ThrowsExactly<MonitorSettingException>(() => EncryptionKeyAddress.FromText(url));
    }

    [TestMethod]
    [DataRow("https://ezvault.vault.azure.net/keys/records", "ezvault")]
    [DataRow("https://gov.vault.usgovcloudapi.net/keys/records/", "gov")]
    public void EncryptionKeyAddressTakesEveryCloudTest(string url, string vault)
    {
        EncryptionKeyAddress address = EncryptionKeyAddress.FromText(url);

        Assert.AreEqual(vault, address.Vault);
        Assert.AreEqual("records", address.Key);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("history")]
    [DataRow("http://ezstore.blob.core.windows.net/history")]
    [DataRow("https://ezstore.blob.core.windows.net")]
    [DataRow("https://ezstore.blob.core.windows.net/history/scans")]
    [DataRow("https://ezstore.blob.core.windows.net/history?sv=1&sig=2")]
    public void HistoryContainerAddressRefusesAnythingButAContainerTest(string? url)
    {
        Assert.ThrowsExactly<MonitorSettingException>(() => HistoryContainerAddress.FromText(url));
    }

    [TestMethod]
    public void HistoryContainerAddressFindsTheNamesTest()
    {
        HistoryContainerAddress address = HistoryContainerAddress.FromText("https://ezstore.blob.core.usgovcloudapi.net/history/");

        Assert.AreEqual("ezstore", address.StorageAccount);
        Assert.AreEqual("history", address.Container);
    }

    [TestMethod]
    public async Task OnlyOneRunHoldsTheLockTest()
    {
        BlobRunLock runLock = new(_blobService.CreateContainer());

        IAsyncDisposable? firstLock = await runLock.TryTakeAsync(CancellationToken.None);
        Assert.IsNotNull(firstLock);
        Assert.IsNull(await runLock.TryTakeAsync(CancellationToken.None));

        await firstLock.DisposeAsync();
        Assert.IsNull(_blobService.LeaseID);
        Assert.IsNotNull(await runLock.TryTakeAsync(CancellationToken.None));
    }
}
