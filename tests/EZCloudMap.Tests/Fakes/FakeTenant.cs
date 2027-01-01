namespace EZCloudMap.Tests.Fakes;

/// Azure's own answer shapes for a tiny tenant: one vault, one app, one nested group.
public static class FakeTenant
{
    public const string SubscriptionID = "/subscriptions/aaaa";
    public const string VaultID = "/subscriptions/aaaa/resourcegroups/rg1/providers/microsoft.keyvault/vaults/kv1";
    private const string OwnerRole = "/subscriptions/aaaa/providers/Microsoft.Authorization/roleDefinitions/OWNER1";

    public static FakeAzureReader Create()
    {
        return new FakeAzureReader()
            .Answer("resourcecontainers", """
                [
                  {"id":"/subscriptions/AAAA","name":"prod","type":"microsoft.resources/subscriptions","tenantId":"t1"},
                  {"id":"/subscriptions/AAAA/resourceGroups/RG1","name":"RG1","type":"microsoft.resources/subscriptions/resourcegroups","tenantId":"t1"}
                ]
                """)
            .Answer("policyresources", "[]")
            .Answer("resources | where type in~", """
                [
                  {"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.KeyVault/vaults/KV1","name":"KV1","type":"microsoft.keyvault/vaults","location":"westeurope",
                   "properties":{"enableRbacAuthorization":true,"publicNetworkAccess":"Enabled","networkAcls":{"defaultAction":"Deny","ipRules":[{"value":"198.51.100.4/32"}]}}},
                  {"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.OperationalInsights/workspaces/LOG1","name":"LOG1","type":"microsoft.operationalinsights/workspaces","location":"westeurope",
                   "properties":{"customerId":"ws-guid"}},
                  {"id":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.OperationsManagement/solutions/SecurityInsights(LOG1)","name":"SecurityInsights(LOG1)","type":"microsoft.operationsmanagement/solutions","location":"westeurope",
                   "properties":{"workspaceResourceId":"/subscriptions/AAAA/resourceGroups/RG1/providers/Microsoft.OperationalInsights/workspaces/LOG1"}}
                ]
                """)
            .Answer("microsoft.authorization/roledefinitions", """
                [
                  {"id":"/providers/Microsoft.Authorization/RoleDefinitions/owner1","name":"owner1","properties":{"roleName":"Owner","type":"BuiltInRole","permissions":[{"actions":["*"],"notActions":[],"dataActions":[],"notDataActions":[]}]}},
                  {"id":"/providers/Microsoft.Authorization/RoleDefinitions/unused1","name":"unused1","properties":{"roleName":"Unused","type":"BuiltInRole","permissions":[]}}
                ]
                """)
            .Answer("microsoft.authorization/roleassignments", $$$"""
                [{"id":"ra1","properties":{"principalId":"GROUP1","principalType":"Group","scope":"/subscriptions/AAAA","roleDefinitionId":"{{{OwnerRole}}}","createdOn":"2026-12-01T10:00:00Z"}}]
                """)
            .Answer("Microsoft.Authorization/roleAssignments?", $$$"""
                [
                  {"id":"ra1","properties":{"principalId":"group1","principalType":"Group","scope":"/subscriptions/aaaa","roleDefinitionId":"{{{OwnerRole}}}","createdOn":"2026-12-01T10:00:00.0000000Z"}},
                  {"id":"ra2","properties":{"principalId":"gone1","principalType":"User","scope":"/","roleDefinitionId":"{{{OwnerRole}}}"}}
                ]
                """)
            .Answer("alertRules?", """
                [{"name":"RULE1","kind":"NRT","properties":{"displayName":"Role granted","enabled":true,"severity":"High","query":"AzureActivity | where OperationNameValue has 'roleAssignments/write'"}}]
                """)
            .Answer("automationRules?", """
                [{"name":"auto1","properties":{"displayName":"Close low","triggeringLogic":{"isEnabled":true},"actions":[{"actionConfiguration":{"status":"Closed"}}]}}]
                """)
            .Answer("logs:ws-guid", """[["AzureActivity","2026-12-31T09:00:00Z"]]""")
            .Answer("/v1.0/organization", """[{"id":"t1","displayName":"Tiny"}]""")
            .Answer("$filter=appId eq", """[{"id":"graph1","appRoles":[{"id":"r1","value":"Directory.Read.All"}]}]""")
            .Answer("/appRoleAssignedTo", """[{"principalId":"app1","appRoleId":"r1","principalDisplayName":"deploy"}]""")
            .Answer("/v1.0/servicePrincipals?$select", """
                [
                  {"id":"app1","appId":"client1","displayName":"deploy","servicePrincipalType":"Application","accountEnabled":true,"appOwnerOrganizationId":"t1","keyCredentials":[],"passwordCredentials":[]},
                  {"id":"foreign1","appId":"client2","displayName":"Some Microsoft app","servicePrincipalType":"Application","accountEnabled":true,"appOwnerOrganizationId":"t2","keyCredentials":[],"passwordCredentials":[]}
                ]
                """)
            .Answer("/v1.0/applications?", """
                [{"id":"obj1","appId":"client1","displayName":"deploy",
                  "keyCredentials":[{"keyId":"k1","type":"AsymmetricX509Cert","usage":"Sign","endDateTime":"2027-01-01T00:00:00Z"}],
                  "passwordCredentials":[{"keyId":"p1","displayName":"ci","hint":"abc","startDateTime":"2026-01-01T00:00:00Z","endDateTime":"2027-06-01T00:00:00Z"}]}]
                """)
            .Answer("/applications/obj1/owners", "[]")
            .Answer("/owners?", "[]")
            .Answer("/beta/groups/group1/members", """
                [{"@odata.type":"#microsoft.graph.servicePrincipal","id":"app1","displayName":"deploy"},{"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"}]
                """)
            .Answer("/beta/groups/group2/members", """[{"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada"}]""")
            .Answer("directory/roleDefinitions", """[{"id":"ga","displayName":"Global Administrator","isBuiltIn":true},{"id":"aa","displayName":"Application Administrator","isBuiltIn":true}]""")
            .Answer("directory/roleAssignments", """[{"principalId":"user1","roleDefinitionId":"aa","directoryScopeId":"/obj1"}]""")
            .Answer("getByIds", """
                [
                  {"@odata.type":"#microsoft.graph.group","id":"group1","displayName":"Outer"},
                  {"@odata.type":"#microsoft.graph.group","id":"group2","displayName":"Inner"},
                  {"@odata.type":"#microsoft.graph.user","id":"user1","displayName":"Ada","userPrincipalName":"ada@tiny.example","userType":"Guest","accountEnabled":true}
                ]
                """);
    }
}
