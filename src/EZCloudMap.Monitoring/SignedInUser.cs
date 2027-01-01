using System.Text.Json;

namespace EZCloudMap.Monitoring;

/// Who App Service says is signed in. App Service checks the sign-in and then adds this header itself.
public class SignedInUser
{
    public const string PrincipalHeader = "X-MS-CLIENT-PRINCIPAL";
    public const string ReaderRole = "Reader";
    public const string ApproverRole = "Approver";

    public string Name { get; }
    public bool CanRead { get; }
    public bool CanApprove { get; }

    private SignedInUser(string name, List<string> roles)
    {
        Name = name;
        CanApprove = roles.Contains(ApproverRole);
        CanRead = CanApprove || roles.Contains(ReaderRole);
    }

    public static SignedInUser? FromHeader(string? principalHeader, bool isSignInEnforced)
    {
        // With sign-in turned off, App Service lets anyone send this header, so it proves nothing.
        if (!isSignInEnforced || string.IsNullOrEmpty(principalHeader))
        {
            return null;
        }
        try
        {
            using JsonDocument principal = JsonDocument.Parse(
                Convert.FromBase64String(principalHeader)
            );
            string nameClaimType = GetText(principal.RootElement, "name_typ") ?? "name";
            string roleClaimType = GetText(principal.RootElement, "role_typ") ?? "roles";
            string? name = null;
            List<string> roles = [];
            foreach (JsonElement claim in principal.RootElement.GetProperty("claims").EnumerateArray())
            {
                string? claimType = GetText(claim, "typ");
                string claimText = GetText(claim, "val") ?? "";
                if (claimType == "preferred_username" || (name == null && claimType == nameClaimType))
                {
                    name = claimText;
                }
                if (claimType == roleClaimType || claimType == "roles")
                {
                    roles.Add(claimText);
                }
            }
            return name == null ? null : new SignedInUser(name, roles);
        }
        catch (Exception ex)
            when (ex is FormatException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return null;
        }
    }

    private static string? GetText(JsonElement element, string propertyName)
    {
        return element.TryGetProperty(propertyName, out JsonElement text) ? text.GetString() : null;
    }
}
