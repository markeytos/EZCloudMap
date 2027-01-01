using System.Net;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Monitoring;
using EZCloudMap.Tests.Fakes;
using Microsoft.Extensions.Time.Testing;

namespace EZCloudMap.Tests;

[TestClass]
public class ChangeActorTests
{
    private const string Subscription = "/subscriptions/aaaa";
    private const string VaultID = Subscription + "/resourcegroups/rg1/providers/microsoft.keyvault/vaults/kv1";
    private const string PrincipalID = "11111111-2222-3333-4444-555555555555";
    private const string RoleID = "99999999-8888-7777-6666-555555555555";
    private const string KeyID = "77777777-2222-3333-4444-555555555555";
    private const string ActivityLog = "eventtypes/management/values";
    private const string AuditLog = "auditLogs/directoryAudits";
    private static readonly DateTimeOffset Now = new(2026, 12, 31, 10, 0, 0, TimeSpan.Zero);

    private readonly FakeAzureReader _reader = new();
    private readonly CloudEdge _roleEdge = new CloudEdge("entra:" + PrincipalID, Subscription, EdgeKinds.Role, "Owner")
        .With(SettingNames.RoleDefinitionID, "role:" + RoleID);
    private readonly CloudEdge _memberEdge = new("entra:user2", "entra:group2", EdgeKinds.Member, "member");

    private readonly CloudEdge _policyEdge = new("entra:user2", VaultID, EdgeKinds.AccessPolicy, "access policy");

    private async Task<ChangeActor> FindAsync(string changeKey, string nodeID = "node")
    {
        Snapshot snapshot = new(Now, "t1", "Tiny", [], [], [_roleEdge, _memberEdge, _policyEdge]);
        TenantChange change = new(changeKey, Severity.High, ChangeTopic.Resource, "title", "detail", nodeID, new ScanPlace(ScanAreas.Resources, null));
        ChangeActorFinder finder = new(_reader, new FakeTimeProvider(Now));
        List<ChangeActor> actors = await finder.FindAsync([change], snapshot, snapshot, Now.AddHours(-1), CancellationToken.None);
        return actors.Single();
    }

    private static string MakeEvent(string caller, string operation, string resourceID, string status = "Succeeded", string properties = "{}", string correlationID = "c1")
    {
        return $$$"""{"caller":"{{{caller}}}","correlationId":"{{{correlationID}}}","eventTimestamp":"2026-12-31T09:30:00Z","operationName":{"value":"{{{operation}}}"},"resourceId":"{{{resourceID}}}","status":{"value":"{{{status}}}"},"properties":{{{properties}}}}""";
    }

    private static string MakeAudit(string userName, string activity, string oldValue, string newValue, string result = "success")
    {
        return $$$"""{"activityDisplayName":"{{{activity}}}","activityDateTime":"2026-12-31T09:30:00Z","result":"{{{result}}}","initiatedBy":{"user":{"id":"{{{userName}}}-id","userPrincipalName":"{{{userName}}}"},"app":null},"targetResources":[{"id":"user2","modifiedProperties":[{"displayName":"x","oldValue":{{{oldValue}}},"newValue":{{{newValue}}}}]}]}""";
    }

    [TestMethod]
    public async Task FindNamesWhoGaveARoleTest()
    {
        string assignmentID = Subscription + "/providers/Microsoft.Authorization/roleAssignments/x";
        string body = $$$"""{"requestbody":"{\"Properties\":{},\"properties\":{\"roleDefinitionId\":\"/providers/Microsoft.Authorization/roleDefinitions/{{{RoleID}}}\",\"principalId\":\"{{{PrincipalID}}}\"}}"}""";
        string operation = "Microsoft.Authorization/roleAssignments/write";
        _reader.Answer(ActivityLog, $"[{MakeEvent("ada@tiny.example", operation, assignmentID, "Started", body)},{MakeEvent("ada@tiny.example", operation, assignmentID)}]");

        ChangeActor actor = await FindAsync("+" + _roleEdge.Key);

        Assert.AreEqual(ActorStates.Found, actor.State);
        Assert.AreEqual("ada@tiny.example, 31 Dec 2026, 09:30 UTC.", actor.Summary);
        Assert.AreEqual(Now.AddMinutes(-30), actor.ChangedOn);
    }

    [TestMethod]
    public async Task FindLooksForChangedAccessWhereItWasGivenTest()
    {
        string assignmentID = Subscription + "/providers/Microsoft.Authorization/roleAssignments/x";
        string customRoleID = Subscription + "/providers/Microsoft.Authorization/roleDefinitions/" + RoleID;
        string properties = $$$"""{"principalId":"{{{PrincipalID}}}","roleDefinitionId":"{{{RoleID}}}"}""";
        _reader.Answer(AuditLog, $"[{MakeAudit("innocent", "Update user", "null", "null")}]");
        _reader.Answer(
            ActivityLog,
            $"""
            [{MakeEvent("mallory", "Microsoft.KeyVault/vaults/write", VaultID)},
             {MakeEvent("trudy", "Microsoft.Authorization/roleAssignments/write", assignmentID, properties: properties, correlationID: "c2")},
             {MakeEvent("olga", "Microsoft.Authorization/roleDefinitions/write", customRoleID, correlationID: "c3")}]
            """
        );

        Assert.AreEqual("mallory", (await FindAsync($"+{_policyEdge.Key}|permissions|secrets/all")).Names.Single());
        Assert.AreEqual("trudy", (await FindAsync($"+{_roleEdge.Key}|condition|a|b")).Names.Single());
        Assert.AreEqual("olga", (await FindAsync($"+role:{RoleID}|permissions|+*|-", Subscription)).Names.Single());
    }

    [TestMethod]
    [DataRow("Enable account", "enabled|true", ActorStates.Found)]
    [DataRow("Update user", "enabled|true", ActorStates.Unknown)]
    [DataRow("Restore user", "state|enabled|user", ActorStates.Found)]
    [DataRow("Enable account", "state|enabled|user", ActorStates.Found)]
    [DataRow("Enable account", "state|disabled|user", ActorStates.Unknown)]
    [DataRow("Delete user", "state|deleted|user", ActorStates.Found)]
    [DataRow("Restore user", "state|deleted|user", ActorStates.Unknown)]
    [DataRow("Update service principal", "state|enabled|app", ActorStates.Unknown)]
    [DataRow("Remove service principal", "state|deleted|app", ActorStates.Found)]
    [DataRow("Remove service principal credentials", "state|deleted|app", ActorStates.Unknown)]
    public async Task FindNamesWhoBroughtAnAccountBackTest(string activity, string changedSetting, string expectedState)
    {
        _reader.Answer(AuditLog, $"[{MakeAudit("ada", activity, "null", "null")}]");

        Assert.AreEqual(expectedState, (await FindAsync("+entra:user2|" + changedSetting)).State);
        StringAssert.Contains(Uri.UnescapeDataString(_reader.Requests.Single()), $"activityDisplayName eq 'Enable account'");
    }

    [TestMethod]
    public async Task FindNamesWhoTookARoleAwayTest()
    {
        string properties = $$$"""{"principalId":"{{{PrincipalID.Replace("-", "")}}}","roleDefinitionId":"{{{RoleID.Replace("-", "")}}}"}""";
        string assignmentID = Subscription + "/providers/Microsoft.Authorization/roleAssignments/x";
        _reader.Answer(ActivityLog, $"[{MakeEvent("ada@tiny.example", "Microsoft.Authorization/roleAssignments/delete", assignmentID, properties: properties)}]");

        Assert.AreEqual(ActorStates.Found, (await FindAsync("-" + _roleEdge.Key)).State);
        Assert.AreEqual(ActorStates.Unknown, (await FindAsync("+" + _roleEdge.Key)).State);
    }

    [TestMethod]
    public async Task FindNamesEveryoneWhoCouldHaveDoneItTest()
    {
        string appID = "12121212-2222-3333-4444-555555555555";
        _reader.Answer(ActivityLog, $"[{MakeEvent("ada@tiny.example", "Microsoft.KeyVault/vaults/write", VaultID)},{MakeEvent(appID, "Microsoft.KeyVault/vaults/accessPolicies/write", VaultID + "/accessPolicies/add", correlationID: "c2")}]");
        _reader.Answer("getByIds", $$$"""[{"id":"{{{appID}}}","displayName":"deploy"}]""");

        ChangeActor actor = await FindAsync($"+{VaultID}|publicAccess|open");

        Assert.AreEqual(ActorStates.Several, actor.State);
        CollectionAssert.AreEqual(new List<string> { "ada@tiny.example", "deploy" }, actor.Names);
        Assert.IsNull(actor.ChangedOn);
    }

    [TestMethod]
    public async Task FindIgnoresWhatDoesNotFitTest()
    {
        _reader.Answer(ActivityLog, $"[{MakeEvent("a@x", "Microsoft.KeyVault/vaults/write", VaultID, "Failed")},{MakeEvent("b@x", "Microsoft.KeyVault/vaults/write", VaultID + "2")},{MakeEvent("c@x", "Microsoft.Storage/storageAccounts/listKeys/action", VaultID)}]");

        ChangeActor actor = await FindAsync($"+{VaultID}|publicAccess|open");

        Assert.AreEqual(ActorStates.Unknown, actor.State);
        Assert.Contains("Nothing in the log fits", actor.Summary);
        Assert.IsEmpty(actor.Names);
    }

    [TestMethod]
    public async Task FindReadsTheEntraLogTest()
    {
        _reader.Answer(AuditLog, $"[{MakeAudit("ada", "Add member to group", "null", "\"\\\"group2\\\"\"")},{MakeAudit("bob", "Remove member from group", "\"\\\"group2\\\"\"", "null")},{MakeAudit("eve", "Add member to group", "null", "\"\\\"group2\\\"\"", "failure")}]");

        Assert.AreEqual("ada", (await FindAsync("+" + _memberEdge.Key)).Names.Single());
        Assert.AreEqual("bob", (await FindAsync("-" + _memberEdge.Key)).Names.Single());
    }

    [TestMethod]
    public async Task FindTellsANewCredentialFromTheOldOnesTest()
    {
        _reader.Answer(AuditLog, $"[{MakeAudit("ada", "Update application", "\"[old]\"", $"\"[old],[KeyIdentifier={KeyID}]\"")},{MakeAudit("bob", "Update application", $"\"[KeyIdentifier={KeyID}]\"", $"\"[KeyIdentifier={KeyID}],[third]\"")}]");

        Assert.AreEqual("ada", (await FindAsync($"+credential:app1:{KeyID}")).Names.Single());
        Assert.AreEqual(ActorStates.Unknown, (await FindAsync($"-credential:app1:{KeyID}")).State);
    }

    [TestMethod]
    public async Task FindSaysWhichPermissionIsMissingTest()
    {
        _reader.Fail(AuditLog, HttpStatusCode.Forbidden).Fail(ActivityLog, HttpStatusCode.InternalServerError);

        Assert.AreEqual("Unknown. The Entra audit log needs the permission AuditLog.Read.All.", (await FindAsync("+" + _memberEdge.Key)).Summary);
        Assert.AreEqual("Unknown. The Azure activity log could not be read.", (await FindAsync("+" + _roleEdge.Key)).Summary);
    }

    [TestMethod]
    public async Task FindDoesNotGuessForAMachineTest()
    {
        string machineID = Subscription + "/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1";
        _reader.Answer(ActivityLog, $"[{MakeEvent("ada@x", "Microsoft.Compute/virtualMachines/write", machineID)}]");

        Assert.AreEqual(ActorStates.Unknown, (await FindAsync($"+{machineID}|exposure")).State);
    }
}
