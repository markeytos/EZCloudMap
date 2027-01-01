using System.Net;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

/// Scans the same small tenant twice, with something different the second time.
[TestClass]
public class ScanComparisonTests
{
    private const string ActivityLogSettings =
        FakeTenant.SubscriptionID + "/providers/Microsoft.Insights/diagnosticSettings";
    private const string LogSetting =
        """[{"name":"toSentinel","properties":{"workspaceId":"/x","logs":[{"category":"Administrative","enabled":true}]}}]""";
    private const string UserBecameGlobalAdmin = """
        [{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/obj1"},{"principalId":"user1","roleDefinitionId":"ga","directoryScopeId":"/"}]
        """;

    private readonly FakeAzureReader _reader = FakeTenant.Create();

    private async Task<Snapshot> ScanAsync()
    {
        return await new TenantScanner(_reader, new FakeTimeProvider()).ScanAsync(_ => { }, CancellationToken.None);
    }

    private static List<TenantChange> Compare(Snapshot baseline, Snapshot current)
    {
        return SnapshotComparer.Compare(new TenantGraph(baseline), new TenantGraph(current));
    }

    private static List<string> GetTitles(Snapshot baseline, Snapshot current)
    {
        return Compare(baseline, current).Select(change => change.Title).ToList();
    }

    [TestMethod]
    public async Task ATenantWithoutEligibleRolesStillReportsNewGlobalAdminsTest()
    {
        _reader.Fail("directory/roleEligibilityScheduleInstances", HttpStatusCode.BadRequest);
        Snapshot baseline = await ScanAsync();
        _reader.Answer("directory/roleAssignments", UserBecameGlobalAdmin);
        Snapshot current = await ScanAsync();

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual("ada@tiny.example was given the Entra role Global Administrator", change.Title);
        Assert.AreEqual(Severity.Critical, change.Severity);
        CollectionAssert.AreEqual(
            new List<string> { ScanAreas.EligibleDirectoryRoles },
            SnapshotComparer.GetAreasNotCompared(baseline, current)
        );
    }

    [TestMethod]
    public async Task UnreadableEntraLogSettingsDontHideOtherLoggingTest()
    {
        _reader.Answer(ActivityLogSettings, LogSetting);
        _reader.Fail("microsoft.aadiam", HttpStatusCode.Forbidden);
        Snapshot baseline = await ScanAsync();
        _reader.Answer(ActivityLogSettings, "[]");
        Snapshot current = await ScanAsync();

        CollectionAssert.AreEqual(new List<string> { "prod stopped sending logs" }, GetTitles(baseline, current));
        CollectionAssert.AreEqual(
            new List<string> { ScanAreas.EntraLogging },
            SnapshotComparer.GetAreasNotCompared(baseline, current)
        );
    }

    [TestMethod]
    public async Task OneUnreadableResourceOnlyHidesItselfTest()
    {
        string vaultSettings = FakeTenant.VaultID + "/providers/Microsoft.Insights/diagnosticSettings";
        _reader.Answer(ActivityLogSettings, LogSetting).Answer(vaultSettings, LogSetting);
        Snapshot baseline = await ScanAsync();
        _reader.Answer(ActivityLogSettings, "[]");
        _reader.Fail(vaultSettings, HttpStatusCode.Conflict);
        Snapshot current = await ScanAsync();

        CollectionAssert.AreEqual(new List<string> { "prod stopped sending logs" }, GetTitles(baseline, current));
        ScanCoverage logging = current.Coverage.Single(coverage => coverage.Area == ScanAreas.Logging);
        CollectionAssert.AreEqual(new List<string> { FakeTenant.VaultID }, logging.UnreadItems);
    }

    [TestMethod]
    public async Task LosingReaderNeverLooksLikeACleanUpTest()
    {
        Snapshot baseline = await ScanAsync();
        List<string> azureQueries =
        [
            "resourcecontainers", "resources | where type in~", "microsoft.authorization/roledefinitions",
            "microsoft.authorization/roleassignments",
        ];
        azureQueries.ForEach(query => _reader.Answer(query, "[]"));
        Snapshot current = await ScanAsync();

        Assert.IsEmpty(Compare(baseline, current));
        List<string> azureAreas =
        [
            ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Policies,
            ScanAreas.Logging, ScanAreas.Defender, ScanAreas.Sentinel, ScanAreas.LogTables,
        ];
        CollectionAssert.AreEquivalent(azureAreas, SnapshotComparer.GetAreasNotCompared(baseline, current));
    }

    [TestMethod]
    [DataRow("directory/roleAssignments", ScanAreas.DirectoryRoles)]
    [DataRow("directory/roleDefinitions", ScanAreas.DirectoryRoles)]
    [DataRow("/v1.0/servicePrincipals?$select", ScanAreas.Apps)]
    [DataRow("$filter=appId eq", ScanAreas.Apps)]
    [DataRow("/v1.0/organization", ScanAreas.Apps)]
    [DataRow("microsoft.authorization/roledefinitions", ScanAreas.AzureRoles)]
    public async Task AnEmptyAnswerIsNotCompleteWhenEveryTenantHasRowsTest(string path, string area)
    {
        _reader.Answer(path, "[]");

        Snapshot snapshot = await ScanAsync();

        Assert.IsFalse(snapshot.IsAreaComplete(area));
    }

    [TestMethod]
    public async Task NoRoleAssignmentsAtAllIsNotCompleteTest()
    {
        _reader.Answer("microsoft.authorization/roleassignments", "[]").Answer("Microsoft.Authorization/roleAssignments?", "[]");

        Snapshot snapshot = await ScanAsync();

        Assert.IsFalse(snapshot.IsAreaComplete(ScanAreas.AzureRoles));
    }

    [TestMethod]
    public async Task FailedRoleNamesDontRenameAnybodysAccessTest()
    {
        Snapshot baseline = await ScanAsync();
        _reader.Fail("microsoft.authorization/roledefinitions", HttpStatusCode.ServiceUnavailable);
        Snapshot withoutNames = await ScanAsync();

        Assert.IsEmpty(Compare(baseline, withoutNames));
        Assert.IsEmpty(Compare(withoutNames, baseline));
    }

    [TestMethod]
    public async Task AppOwnersAreOnlyNewWhenAppsWereReadTest()
    {
        _reader.Answer("/applications/obj1/owners", """[{"@odata.type":"#microsoft.graph.user","id":"user1"}]""");
        Snapshot current = await ScanAsync();
        _reader.Fail("/applications/obj1/owners", HttpStatusCode.ServiceUnavailable);
        Snapshot baselineWithoutOwners = await ScanAsync();
        _reader.StopFailing().Answer("/applications/obj1/owners", "[]");
        Snapshot baseline = await ScanAsync();

        Assert.IsEmpty(Compare(baselineWithoutOwners, current));
        CollectionAssert.AreEqual(
            new List<string> { "ada@tiny.example became an owner of deploy" },
            GetTitles(baseline, current)
        );
    }

    [TestMethod]
    public async Task ASecondLimitedRoleIsNewAccessTest()
    {
        Snapshot baseline = await ScanAsync();
        _reader.Answer("directory/roleAssignments", """
            [{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/obj1"},{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/obj2"}]
            """);
        Snapshot current = await ScanAsync();

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual("ada@tiny.example was given the Entra role Application Administrator, limited scope", change.Title);
        Assert.Contains("/obj2", change.Detail);
    }

    [TestMethod]
    public async Task ASubscriptionThatMovesAgainIsAnotherChangeTest()
    {
        Snapshot baseline = await ScanUnderAsync("locked");
        Snapshot firstMove = await ScanUnderAsync("staging");
        Snapshot secondMove = await ScanUnderAsync("open");

        Assert.AreNotEqual(Compare(baseline, firstMove).Single().Key, Compare(baseline, secondMove).Single().Key);
    }

    private async Task<Snapshot> ScanUnderAsync(string managementGroup)
    {
        _reader.Answer("resourcecontainers", $$"""
            [{"id":"/subscriptions/AAAA","name":"prod","type":"microsoft.resources/subscriptions","ancestors":[{"name":"{{managementGroup}}"}]}]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    [DataRow("microsoft.compute/virtualmachines/read", "*", "The custom role Ops helper now allows more", Severity.Critical)]
    [DataRow("*", "microsoft.compute/virtualmachines/read", "The custom role Ops helper now allows less", Severity.Low)]
    public async Task AnEditedCustomRoleIsReportedTest(string before, string after, string title, Severity severity)
    {
        Snapshot baseline = await ScanWithCustomRoleAsync(before);
        Snapshot current = await ScanWithCustomRoleAsync(after);

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual(title, change.Title);
        Assert.AreEqual(severity, change.Severity);
    }

    private async Task<Snapshot> ScanWithCustomRoleAsync(string allowedAction)
    {
        _reader.Answer("microsoft.authorization/roledefinitions", $$$"""
            [{"id":"/x/OWNER1","properties":{"roleName":"Ops helper","type":"CustomRole","permissions":[{"actions":["{{{allowedAction}}}"]}]}}]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    public async Task AnEditedCustomEntraRoleIsReportedTest()
    {
        _reader.Answer("directory/roleAssignments", """[{"principalId":"user1","roleDefinitionId":"cc","directoryScopeId":"/"}]""");
        Snapshot baseline = await ScanWithCustomEntraRoleAsync("microsoft.directory/groups/standard/read");
        Snapshot current = await ScanWithCustomEntraRoleAsync("microsoft.directory/groups/members/update");

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual("The custom role Group helper now allows more", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
    }

    private async Task<Snapshot> ScanWithCustomEntraRoleAsync(string allowedAction)
    {
        _reader.Answer("directory/roleDefinitions", $$"""
            [{"id":"cc","displayName":"Group helper","isBuiltIn":false,"rolePermissions":[{"allowedResourceActions":["{{allowedAction}}"]}]}]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    [DataRow("https://token.actions.githubusercontent.com", "repo:evil/app", "deploy now trusts another subject to sign in as it")]
    [DataRow("https://evil.example", "repo:contoso/app", "deploy now trusts another issuer to sign in as it")]
    public async Task ARepointedFederatedCredentialIsReportedTest(string issuer, string subject, string title)
    {
        Snapshot baseline = await ScanWithFederatedCredentialAsync(
            "https://token.actions.githubusercontent.com",
            "repo:contoso/app"
        );
        Snapshot current = await ScanWithFederatedCredentialAsync(issuer, subject);

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual(title, change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
        Assert.AreEqual("entra:app1", change.NodeID);
    }

    private async Task<Snapshot> ScanWithFederatedCredentialAsync(string issuer, string subject)
    {
        _reader.Answer(
            "/applications/obj1/federatedIdentityCredentials",
            $$"""[{"id":"f1","name":"gh","issuer":"{{issuer}}","subject":"{{subject}}"}]"""
        );
        return await ScanAsync();
    }

    [TestMethod]
    public async Task AnAppThatIsEnabledAgainIsReportedTest()
    {
        Snapshot enabled = await ScanAsync();
        _reader.Answer("/v1.0/servicePrincipals?$select", """
            [{"id":"app1","appId":"client1","displayName":"deploy","servicePrincipalType":"Application","accountEnabled":false,"appOwnerOrganizationId":"t1"}]
            """);
        Snapshot disabled = await ScanAsync();

        TenantChange change = Compare(disabled, enabled).Single();

        Assert.AreEqual("The app deploy was enabled again", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
        Assert.AreEqual(Severity.Low, Compare(enabled, disabled).Single().Severity);
    }

    [TestMethod]
    [DataRow("""{"users":{"includeUsers":["All"],"excludeUsers":["user1"]}}""", "has a new exclusion", Severity.High)]
    [DataRow("""{"users":{"includeUsers":["user1"]}}""", "was edited", Severity.High)]
    [DataRow("""{"users":{"includeUsers":["All"]},"platforms":{"includePlatforms":["android"]}}""", "was edited", Severity.High)]
    [DataRow("""{"users":{"includeUsers":["All"],"includeRoles":["ga"]}}""", "was edited", Severity.Low)]
    public async Task AnEditedConditionalAccessPolicyIsReportedTest(string conditions, string title, Severity severity)
    {
        Snapshot baseline = await ScanWithPolicyAsync("""{"users":{"includeUsers":["All"]}}""", "mfa");
        Snapshot current = await ScanWithPolicyAsync(conditions, "mfa");

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual($"The Conditional Access policy “Require MFA” {title}", change.Title);
        Assert.AreEqual(severity, change.Severity);
    }

    [TestMethod]
    public async Task ADroppedSignInRequirementIsReportedTest()
    {
        string everyone = """{"users":{"includeUsers":["All"]}}""";
        Snapshot baseline = await ScanWithPolicyAsync(everyone, "mfa");
        Snapshot current = await ScanWithPolicyAsync(everyone, "passwordChange");

        Assert.AreEqual(Severity.High, Compare(baseline, current).Single().Severity);
    }

    private async Task<Snapshot> ScanWithPolicyAsync(string conditions, string control)
    {
        _reader.Answer("conditionalAccess/policies", $$"""
            [{"id":"ca1","displayName":"Require MFA","state":"enabled","conditions":{{conditions}},
              "grantControls":{"operator":"OR","builtInControls":["{{control}}"],"authenticationStrength":null} }]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    public async Task ARemovedRoleConditionIsReportedTest()
    {
        Snapshot unlimited = await ScanAsync();
        _reader.Answer("Microsoft.Authorization/roleAssignments?", """
            [{"id":"ra1","properties":{"principalId":"group1","principalType":"Group","scope":"/subscriptions/aaaa","roleDefinitionId":"/x/OWNER1","condition":"@Request[x] GuidEquals {y}"}},
             {"id":"ra2","properties":{"principalId":"gone1","principalType":"User","scope":"/","roleDefinitionId":"/x/OWNER1"}}]
            """);
        Snapshot limited = await ScanAsync();

        TenantChange change = Compare(limited, unlimited).Single();

        Assert.AreEqual("The condition was removed from the role Owner of Outer on prod", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
        Assert.AreEqual(Severity.Low, Compare(unlimited, limited).Single().Severity);
    }

    [TestMethod]
    public async Task AWidenedAccessPolicyIsReportedTest()
    {
        Snapshot baseline = await ScanWithAccessPolicyAsync("list");
        Snapshot current = await ScanWithAccessPolicyAsync("all");

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual("ada@tiny.example can now do more in KV1", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
        Assert.Contains("secrets/all", change.Detail);
    }

    private async Task<Snapshot> ScanWithAccessPolicyAsync(string permission)
    {
        _reader.Answer("resources | where type in~", $$$"""
            [{"id":"{{{FakeTenant.VaultID}}}","name":"KV1","type":"microsoft.keyvault/vaults",
              "properties":{"accessPolicies":[{"objectId":"user1","permissions":{"secrets":["{{{permission}}}"]}}]}}]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    public async Task AnAutomationEditedToCloseIncidentsIsReportedTest()
    {
        Snapshot current = await ScanAsync();
        _reader.Answer("automationRules?", """
            [{"name":"auto1","properties":{"displayName":"Close low","triggeringLogic":{"isEnabled":true},"actions":[]}}]
            """);
        Snapshot baseline = await ScanAsync();

        TenantChange change = Compare(baseline, current).Single();

        Assert.AreEqual("The automation “Close low” now closes incidents by itself", change.Title);
        Assert.AreEqual(Severity.High, change.Severity);
    }

    [TestMethod]
    public async Task AMachineThatGetsAPublicAddressIsReportedTest()
    {
        Snapshot baseline = await ScanWithMachineAsync("");
        Snapshot current = await ScanWithMachineAsync(
            $$""","publicIPAddress":{"id":"{{FakeTenant.SubscriptionID}}/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/ip1"} """
        );

        List<TenantChange> changes = Compare(baseline, current);

        Assert.HasCount(1, changes.Where(change => change.Title.StartsWith("vm1 ")).ToList());
        Assert.AreNotEqual(Severity.Low, changes[0].Severity);
    }

    private async Task<Snapshot> ScanWithMachineAsync(string publicAddress)
    {
        string group = FakeTenant.SubscriptionID + "/resourceGroups/rg1/providers";
        _reader.Answer("resources | where type in~", $$$"""
            [{"id":"{{{group}}}/Microsoft.Compute/virtualMachines/vm1","name":"vm1","type":"microsoft.compute/virtualmachines",
              "properties":{"networkProfile":{"networkInterfaces":[{"id":"{{{group}}}/Microsoft.Network/networkInterfaces/nic1"}]} } },
             {"id":"{{{group}}}/Microsoft.Network/publicIPAddresses/ip1","name":"ip1","type":"microsoft.network/publicipaddresses","properties":{"ipAddress":"203.0.113.9"}},
             {"id":"{{{group}}}/Microsoft.Network/networkInterfaces/nic1","name":"nic1","type":"microsoft.network/networkinterfaces",
              "properties":{"networkSecurityGroup":{"id":"{{{group}}}/Microsoft.Network/networkSecurityGroups/nsg1"},
                "ipConfigurations":[{"properties":{"subnet":{"id":"{{{group}}}/Microsoft.Network/virtualNetworks/n1/subnets/s1"}{{{publicAddress}}} } }]} },
             {"id":"{{{group}}}/Microsoft.Network/networkSecurityGroups/nsg1","name":"nsg1","type":"microsoft.network/networksecuritygroups","properties":{"securityRules":[]}}]
            """);
        return await ScanAsync();
    }

    [TestMethod]
    public async Task AnUnreadFirewallIsNotAnEmptyOneTest()
    {
        _reader.Answer("resources | where type in~", $$"""
            [{"id":"{{FakeTenant.SubscriptionID}}/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql1","name":"sql1","type":"microsoft.sql/servers","properties":{"publicNetworkAccess":"Enabled"} }]
            """);
        _reader.Answer("/firewallRules?", """[{"properties":{"startIpAddress":"0.0.0.0","endIpAddress":"255.255.255.255"}}]""");
        Snapshot open = await ScanAsync();
        _reader.Fail("/firewallRules?", HttpStatusCode.Conflict);
        Snapshot unread = await ScanAsync();
        _reader.StopFailing().Answer("/firewallRules?", "[]");
        Snapshot closed = await ScanAsync();

        Assert.IsEmpty(Compare(open, unread));
        Assert.IsEmpty(Compare(unread, open));
        Assert.Contains("sql1 can now be reached from anywhere", GetTitles(closed, open));
    }
}
