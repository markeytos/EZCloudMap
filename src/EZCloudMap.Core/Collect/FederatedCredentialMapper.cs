using System.Text.Json;
using EZCloudMap.Core.Models;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Core.Collect;

/// Apps and managed identities describe the outside identities they trust with the same fields.
public static class FederatedCredentialMapper
{
    public static CloudNode Map(
        string credentialNodeID,
        string? name,
        JsonElement trustedIdentity,
        string? parentID
    )
    {
        return new CloudNode(credentialNodeID, NodeTypes.Credential, name ?? "Federated", parentID)
            .With(SettingNames.CredentialType, CredentialTypes.Federated)
            .With(SettingNames.Issuer, trustedIdentity.GetText("issuer"))
            .With(
                SettingNames.Subject,
                trustedIdentity.GetText("subject")
                    ?? trustedIdentity.GetText("claimsMatchingExpression.value")
            );
    }
}
