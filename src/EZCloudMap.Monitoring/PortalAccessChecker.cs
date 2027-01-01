using System.Text.Json;
using EZCloudMap.Core.Monitor;
using EZCloudMap.Core.Services;

namespace EZCloudMap.Monitoring;

/// Reads who was given a role on the EZCloudMap site, from its sign-in app in Entra.
public class PortalAccessChecker
{
    private const string GroupType = "#microsoft.graph.group";
    private static readonly List<string> SiteRoles = [SignedInUser.ReaderRole, SignedInUser.ApproverRole];

    private readonly IAzureReader _reader;
    private readonly TimeProvider _clock;
    private readonly string? _siteName;

    /// Without a site name there is no site, as on the command line, and nothing is checked.
    public PortalAccessChecker(IAzureReader reader, TimeProvider clock, string? siteName)
    {
        _reader = reader;
        _clock = clock;
        _siteName = siteName;
    }

    /// Returns null when there is no site. After a failed check it still holds the earlier answer,
    /// because not being able to look doesn't mean that nobody has access.
    public async Task<PortalAccessReport?> CheckAsync(
        PortalAccessReport? earlierReport,
        CancellationToken cancellationToken
    )
    {
        if (string.IsNullOrEmpty(_siteName))
        {
            return null;
        }
        try
        {
            return await ReadAsync(_siteName, cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            string problem = ex switch
            {
                PortalCheckException => ex.Message,
                AzureReadException { IsDenied: true } =>
                    "EZCloudMap may not read its own sign-in app. It needs Application.Read.All and Directory.Read.All.",
                _ => "Entra did not answer when EZCloudMap asked who has access to its site.",
            };
            return new PortalAccessReport(
                problem,
                earlierReport?.CheckedOn,
                earlierReport?.IsAssignmentRequired ?? true,
                earlierReport?.Users ?? []
            );
        }
    }

    private async Task<PortalAccessReport> ReadAsync(string siteName, CancellationToken cancellationToken)
    {
        string uniqueName = $"{siteName}-sign-in";
        JsonElement signInApp = await ReadOnlyOneAsync(
            $"/v1.0/applications?$filter=uniqueName eq '{uniqueName}'&$select=id,appId",
            uniqueName,
            cancellationToken
        );
        JsonElement service = await ReadOnlyOneAsync(
            $"/v1.0/servicePrincipals?$filter=appId eq '{signInApp.GetText("appId")}'&$select=id,appRoleAssignmentRequired,appRoles",
            uniqueName,
            cancellationToken
        );
        string? assignmentRequired = service.GetText("appRoleAssignmentRequired");
        Dictionary<string, string> rolesByID = service
            .GetItems("appRoles")
            .Where(role => SiteRoles.Contains(role.GetText("value") ?? ""))
            .ToDictionary(role => role.GetText("id")!, role => role.GetText("value")!);
        if (assignmentRequired == null || rolesByID.Count == 0)
        {
            throw new PortalCheckException($"The sign-in app {uniqueName} does not have the roles of the site.");
        }
        List<JsonElement> assignments = await _reader.ListGraphAsync(
            $"/v1.0/servicePrincipals/{service.GetText("id")}/appRoleAssignedTo?$top=999",
            cancellationToken
        );
        List<PortalUser> users = [];
        foreach (JsonElement assignment in assignments)
        {
            // Without one of these roles someone can sign in at most, and the site shows nothing.
            if (rolesByID.TryGetValue(assignment.GetText("appRoleId") ?? "", out string? role))
            {
                users.AddRange(await ReadHoldersAsync(assignment, role, cancellationToken));
            }
        }
        List<PortalUser> namedUsers = await AddSignInNamesAsync(users, cancellationToken);
        return new PortalAccessReport(
            null,
            _clock.GetUtcNow(),
            assignmentRequired == "true",
            namedUsers
        );
    }

    private async Task<JsonElement> ReadOnlyOneAsync(
        string path,
        string uniqueName,
        CancellationToken cancellationToken
    )
    {
        List<JsonElement> found = await _reader.ListGraphAsync(path, cancellationToken);
        return found.Count == 1
            ? found[0]
            : throw new PortalCheckException(
                $"The sign-in app {uniqueName} was not found, so nobody checks who can open the site."
            );
    }

    /// Entra gives app roles to the direct members of a group, but not to groups inside it.
    private async Task<List<PortalUser>> ReadHoldersAsync(
        JsonElement assignment,
        string role,
        CancellationToken cancellationToken
    )
    {
        string principalID = assignment.GetText("principalId")!;
        string principalName = assignment.GetText("principalDisplayName") ?? principalID;
        if (assignment.GetText("principalType") != "Group")
        {
            return [new PortalUser(principalID, principalName, role, null)];
        }
        List<JsonElement> members = await _reader.ListGraphAsync(
            $"/beta/groups/{principalID}/members?$select=id,displayName&$top=999",
            cancellationToken
        );
        return members
            .Where(member => member.GetText("@odata.type") != GroupType)
            .Select(member => new PortalUser(
                member.GetText("id")!,
                member.GetText("displayName") ?? member.GetText("id")!,
                role,
                principalName
            ))
            .ToList();
    }

    /// People can pick their own display name in many tenants, but not the name they sign in with.
    private async Task<List<PortalUser>> AddSignInNamesAsync(
        List<PortalUser> users,
        CancellationToken cancellationToken
    )
    {
        List<PortalUser> distinctUsers = users
            .OrderBy(user => user.ThroughGroup != null)
            .DistinctBy(user => $"{user.ObjectID}|{user.Role}")
            .ToList();
        if (distinctUsers.Count == 0)
        {
            return distinctUsers;
        }
        List<JsonElement> people = await _reader.GetDirectoryObjectsAsync(
            distinctUsers.Select(user => user.ObjectID).Distinct().ToList(),
            cancellationToken
        );
        Dictionary<string, string> signInNames = people
            .Where(person => !string.IsNullOrEmpty(person.GetText("userPrincipalName")))
            .ToDictionary(person => person.GetText("id")!, person => person.GetText("userPrincipalName")!);
        return distinctUsers
            .Select(user => new PortalUser(
                user.ObjectID,
                signInNames.GetValueOrDefault(user.ObjectID, user.Name),
                user.Role,
                user.ThroughGroup
            ))
            .OrderBy(user => user.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private class PortalCheckException : Exception
    {
        public PortalCheckException(string message)
            : base(message) { }
    }
}
