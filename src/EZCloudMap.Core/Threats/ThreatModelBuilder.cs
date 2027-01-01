using System.Collections.Concurrent;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Collect;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Threats;

/// Draws a data flow diagram of one subscription or resource group and lists its threats by STRIDE.
/// What the scan can prove comes from the findings. Everything else is asked as a question.
public class ThreatModelBuilder
{
    private static readonly List<string> AreasThatMatter =
    [
        ScanAreas.Resources, ScanAreas.AzureRoles, ScanAreas.EligibleRoles, ScanAreas.Apps,
        ScanAreas.Principals, ScanAreas.DirectoryRoles, ScanAreas.EligibleDirectoryRoles,
        ScanAreas.Policies, ScanAreas.Logging,
    ];

    private const string InternetBoundary = "boundary:internet";
    private const string TenantBoundary = "boundary:tenant";
    private const string CertificateBoundary = "boundary:certificates";
    private const int MaxResources = 20;
    private const int MaxActors = 10;
    private const int MaxCertificates = 10;
    private const int MaxNamesInQuestion = 5;

    private static readonly List<string> ProcessTypes =
    [
        .. ResourceTypes.Machines, ResourceTypes.WebApp, ResourceTypes.Kubernetes,
    ];

    private readonly TenantGraph _graph;
    private readonly List<Finding> _findings;
    private readonly List<AppCredential> _credentials;
    private readonly List<AppCertificate> _certificates;
    private readonly ConcurrentDictionary<string, List<string>> _appsByGroup = [];

    public ThreatModelBuilder(TenantGraph graph, List<Finding> findings, List<AppCredential> credentials)
    {
        _graph = graph;
        _findings = findings;
        _credentials = credentials.Where(credential => !credential.IsExpired).ToList();
        _certificates = AppCertificate.FindAll(credentials);
    }

    /// Subscriptions and resource groups that hold something worth drawing, by name.
    public List<CloudNode> GetScopes()
    {
        List<string> usedScopes = _graph
            .GetNodes(NodeTypes.Resource)
            .Where(IsDrawn)
            .SelectMany(resource => _graph.GetScopeChain(resource.ID))
            .Distinct()
            .ToList();
        return usedScopes
            .Select(_graph.Find)
            .Where(scope => scope?.Type is NodeTypes.Subscription or NodeTypes.ResourceGroup)
            .Select(scope => scope!)
            .OrderBy(scope => _graph.GetSubscriptionName(scope.ID), StringComparer.OrdinalIgnoreCase)
            .ThenByDescending(scope => scope.Type == NodeTypes.Subscription)
            .ThenBy(scope => scope.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// The resource group with the most serious findings, as a place to start reading.
    public CloudNode? FindRiskiestScope()
    {
        Dictionary<string, int> seriousCounts = _findings
            .Where(finding => finding.Severity >= Severity.High)
            .SelectMany(finding => finding.RelatedIDs.SelectMany(_graph.GetScopeChain).Distinct())
            .GroupBy(scopeID => scopeID)
            .ToDictionary(sameScope => sameScope.Key, sameScope => sameScope.Count());
        List<CloudNode> scopes = GetScopes();
        return scopes
                .Where(scope => scope.Type == NodeTypes.ResourceGroup)
                .MaxBy(scope => seriousCounts.GetValueOrDefault(scope.ID))
            ?? scopes.FirstOrDefault();
    }

    public ThreatModel Build(CloudNode scope)
    {
        List<CloudNode> resourcesInScope = _graph
            .GetNodes(NodeTypes.Resource)
            .Where(resource => IsDrawn(resource) && _graph.IsWithin(resource.ID, scope.ID))
            .ToList();
        List<DataFlow> allFlows = resourcesInScope.SelectMany(GetAccessFlows).ToList();
        HashSet<string> keysWithFlows = allFlows
            .Where(flow => flow.Level >= AccessLevel.ReadData)
            .SelectMany(flow => new List<string> { flow.FromKey, flow.ToKey })
            .ToHashSet();
        // A flow is what the diagram is for, so a resource without one makes room first.
        List<CloudNode> allResources = resourcesInScope
            .OrderByDescending(resource =>
                keysWithFlows.Contains(resource.ID) || MakeInternetFlow(resource) != null
            )
            .ThenByDescending(CountFindings)
            .ThenBy(resource => resource.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
        List<CloudNode> resources = allResources.Take(MaxResources).ToList();
        HashSet<string> resourceKeys = resources.Select(resource => resource.ID).ToHashSet();
        List<DataFlow> accessFlows = MergeFlows(
            allFlows
                .Where(flow => flow.Level >= AccessLevel.ReadData && resourceKeys.Contains(flow.ToKey))
                .ToList()
        );
        List<string> allActors = accessFlows
            .Where(flow => !resourceKeys.Contains(flow.FromKey))
            .GroupBy(flow => flow.FromKey)
            .OrderByDescending(ownFlows => ownFlows.Max(flow => flow.Level))
            .ThenByDescending(ownFlows => _certificates.Any(certificate =>
                certificate.Apps.Count > 1 && certificate.IsUsedBy(ownFlows.Key)
            ))
            .ThenByDescending(ownFlows => ownFlows.Count())
            .ThenBy(ownFlows => _graph.GetName(ownFlows.Key), StringComparer.OrdinalIgnoreCase)
            .Select(ownFlows => ownFlows.Key)
            .ToList();
        List<string> actors = allActors.Take(MaxActors).ToList();
        // They only reach resources that didn't fit, so they can't be drawn either.
        allActors.AddRange(
            allFlows
                .Where(flow => flow.Level >= AccessLevel.ReadData)
                .Select(flow => flow.FromKey)
                .Distinct()
                .Except(allActors)
                .Except(allResources.Select(resource => resource.ID))
                .ToList()
        );
        List<DataFlow> flows = resources
            .Select(MakeInternetFlow)
            .Where(flow => flow != null)
            .Select(flow => flow!)
            .Concat(
                accessFlows.Where(flow =>
                    resourceKeys.Contains(flow.FromKey) || actors.Contains(flow.FromKey)
                )
            )
            .ToList();

        List<AppCertificate> allCertificates = _certificates
            .Where(certificate => allActors.Any(certificate.IsUsedBy))
            .ToList();
        List<AppCertificate> certificatesOfDrawnApps = allCertificates
            .Where(certificate => actors.Any(certificate.IsUsedBy))
            .ToList();
        List<Threat> certificateThreats = certificatesOfDrawnApps
            .SelectMany(ListCertificateThreats)
            .ToList();
        List<AppCertificate> certificates = certificatesOfDrawnApps
            .OrderByDescending(certificate => GetHighestSeverity(certificate, certificateThreats))
            .ThenByDescending(certificate => certificate.Apps.Count)
            .ThenBy(certificate => certificate.Name, StringComparer.OrdinalIgnoreCase)
            .Take(MaxCertificates)
            // Next to their app, so the lines don't cross more than needed.
            .OrderBy(certificate => actors.FindIndex(certificate.IsUsedBy))
            .ToList();
        flows.AddRange(
            certificates.SelectMany(certificate =>
                actors
                    .Where(certificate.IsUsedBy)
                    .Select(appID => new DataFlow(certificate.Key, appID, "signs in as", AccessLevel.TakeOver))
            )
        );

        List<ThreatElement> elements = certificates.Select(MakeCertificate).ToList();
        if (flows.Any(flow => flow.IsFromInternet))
        {
            bool isOpenToAnyone = resources.Any(resource =>
                CanReadNetworkOf(resource) && NetworkExposureFinder.Find(_graph, resource).IsOpenToAnyone
            );
            elements.Add(
                new ThreatElement(
                    CloudIDs.Internet,
                    ElementKind.Actor,
                    "Internet",
                    isOpenToAnyone ? "Anyone" : "See the flows",
                    InternetBoundary
                )
            );
        }
        elements.AddRange(actors.Select(MakeActor));
        elements.AddRange(resources.Select(MakeResource));
        List<TrustBoundary> boundaries = elements
            .Select(element => element.BoundaryKey)
            .Distinct()
            .Select(MakeBoundary)
            .ToList();
        ThreatModelLayout.Apply(elements, boundaries);

        // Numbered from top to bottom, so a number is easy to find in the picture.
        flows = flows
            .OrderBy(flow => elements.FindIndex(element => element.Key == flow.FromKey))
            .ThenBy(flow => elements.FindIndex(element => element.Key == flow.ToKey))
            .ToList();
        for (int index = 0; index < flows.Count; index++)
        {
            flows[index].Number = index + 1;
        }
        List<Threat> provenThreats = ListProvenThreats(scope, elements, allActors);
        provenThreats.AddRange(
            certificateThreats.Select(threat => AttachToDrawnElement(threat, elements))
        );
        List<Threat> threats = ListThreats(provenThreats, elements, flows);
        AddChangeQuestions(threats, allFlows, elements);
        threats = PutInOrder(threats);
        int hiddenCount =
            (allResources.Count - resources.Count)
            + (allActors.Count - actors.Count)
            + (allCertificates.Count - certificates.Count);
        return new ThreatModel(
            scope,
            _graph.Snapshot.ScannedAt,
            elements,
            boundaries,
            flows,
            threats,
            hiddenCount,
            FindUnreadAreas(scope)
        );
    }

    private List<string> FindUnreadAreas(CloudNode scope)
    {
        return AreasThatMatter.Where(area => !WasReadFor(scope, area)).ToList();
    }

    private bool WasReadFor(CloudNode scope, string area)
    {
        // An area the snapshot doesn't mention was never read.
        ScanCoverage? coverage = _graph.Snapshot.Coverage.Find(coverage => coverage.Area == area);
        if (coverage == null || coverage.State == ScanCoverage.Complete)
        {
            return coverage != null;
        }
        return coverage.HasOnlyItemGaps() && !coverage.UnreadItems.Any(itemID => CanMatterTo(itemID, scope));
    }

    private bool CanMatterTo(string unreadItemID, CloudNode scope)
    {
        // A group can have access anywhere. An Azure item only matters inside or above the scope.
        bool isInAzure = unreadItemID.StartsWith('/');
        return !isInAzure
            || _graph.IsWithin(unreadItemID, scope.ID)
            || _graph.IsWithin(scope.ID, unreadItemID);
    }

    private bool IsDrawn(CloudNode resource)
    {
        return IsProcess(resource)
            || TenantGraph.IsSensitive(resource)
            || resource.IsResourceType(ResourceTypes.LogWorkspace);
    }

    private bool IsProcess(CloudNode resource)
    {
        bool isKnownProcess = ProcessTypes.Contains(resource.GetSetting(SettingNames.ResourceType) ?? "");
        bool runsAsIdentity = _graph.GetOutgoing(resource.ID, EdgeKinds.RunsAs).Count > 0;
        return isKnownProcess || (runsAsIdentity && !TenantGraph.IsSensitive(resource));
    }

    private int CountFindings(CloudNode resource)
    {
        return _findings.Count(finding => finding.NodeID == resource.ID);
    }

    private DataFlow? MakeInternetFlow(CloudNode resource)
    {
        NetworkExposure exposure = NetworkExposureFinder.Find(_graph, resource);
        if (!exposure.IsPublic || !CanReadNetworkOf(resource))
        {
            return null;
        }
        return new DataFlow(
            CloudIDs.Internet,
            resource.ID,
            exposure.AllowedFrom,
            exposure.OpenManagementPorts.Count > 0 ? AccessLevel.TakeOver : AccessLevel.None
        );
    }

    private static bool CanReadNetworkOf(CloudNode resource)
    {
        return TenantGraph.IsSensitive(resource)
            || ProcessTypes.Contains(resource.GetSetting(SettingNames.ResourceType) ?? "");
    }

    private List<DataFlow> GetAccessFlows(CloudNode resource)
    {
        List<DataFlow> flows = [];
        foreach (AccessGrant grant in AccessGrant.ListFor(_graph, resource))
        {
            bool needsActivation = grant.Edge.State == CloudEdge.EligibleState;
            AddFlows(flows, grant.Edge.From, resource, grant.Power, needsActivation);
        }
        return flows;
    }

    private void AddFlows(
        List<DataFlow> flows,
        string principalID,
        CloudNode resource,
        RolePower power,
        bool needsActivation
    )
    {
        if (power.Level == AccessLevel.None)
        {
            return;
        }
        string label = needsActivation ? power.Description + " after activating the role" : power.Description;
        AddFlowsFromCallers(principalID, label);
        // The question about who can change a resource names the group. Its members add nothing to it.
        if (power.Level == AccessLevel.Change)
        {
            return;
        }
        // People in a group are one box. Apps and services each have their own way to sign in, so
        // each of them is a way in of its own.
        string throughGroup = $"{label}, through {_graph.GetName(principalID)}";
        GetAppsInGroup(principalID).ForEach(appID => AddFlowsFromCallers(appID, throughGroup));

        void AddFlowsFromCallers(string identityID, string flowLabel)
        {
            flows.AddRange(
                FindCallers(identityID)
                    .Where(callerID => callerID != resource.ID)
                    .Select(callerID => new DataFlow(
                        callerID,
                        resource.ID,
                        flowLabel,
                        power.Level,
                        needsActivation
                    ))
            );
        }
    }

    // A role on a subscription brings the same group back for every resource in it.
    private List<string> GetAppsInGroup(string groupID)
    {
        return _appsByGroup.GetOrAdd(
            groupID,
            _ =>
                _graph
                    .GetMembers(groupID)
                    .Where(member => member.Type is NodeTypes.App or NodeTypes.ManagedIdentity)
                    .Select(member => member.ID)
                    .ToList()
        );
    }

    /// An identity is only a name tag. The service that runs as it is what makes the call.
    private List<string> FindCallers(string principalID)
    {
        List<string> services = _graph
            .GetIncoming(principalID, EdgeKinds.RunsAs)
            .Select(edge => edge.From)
            .ToList();
        return services.Count == 0 ? [principalID] : services;
    }

    /// One arrow per pair. What someone can always do comes first, and a role they can activate is
    /// only added when it gives more than that.
    private static List<DataFlow> MergeFlows(List<DataFlow> flows)
    {
        List<DataFlow> merged = [];
        foreach (IGrouping<string, DataFlow> samePair in flows.GroupBy(flow => flow.Key))
        {
            DataFlow? standing = samePair.Where(flow => !flow.NeedsActivation).MaxBy(flow => flow.Level);
            DataFlow? onDemand = samePair.Where(flow => flow.NeedsActivation).MaxBy(flow => flow.Level);
            if (standing == null || onDemand == null || onDemand.Level <= standing.Level)
            {
                merged.Add((standing ?? onDemand)!);
                continue;
            }
            merged.Add(
                new DataFlow(
                    standing.FromKey,
                    standing.ToKey,
                    $"{standing.Label}, and {onDemand.Label}",
                    onDemand.Level
                )
            );
        }
        return merged;
    }

    private static ThreatElement MakeCertificate(AppCertificate certificate)
    {
        return new ThreatElement(
            certificate.Key,
            ElementKind.Certificate,
            certificate.Name,
            certificate.Describe(),
            CertificateBoundary,
            certificate.DescribeShortly()
        );
    }

    private ThreatElement MakeActor(string key)
    {
        CloudNode? node = _graph.Find(key);
        string description = node?.Type switch
        {
            NodeTypes.User => node.GetSetting(SettingNames.UserType) == "Guest" ? "Guest user" : "User",
            NodeTypes.Group => "Group",
            NodeTypes.App => "App",
            NodeTypes.ManagedIdentity => "Managed identity",
            NodeTypes.Resource => "Service in " + _graph.GetName(node.ParentID),
            _ => node?.GetSetting(SettingNames.State) == "deleted"
                ? "Deleted identity"
                : "Identity that couldn’t be looked up",
        };
        return new ThreatElement(key, ElementKind.Actor, _graph.GetName(key), description, TenantBoundary);
    }

    private ThreatElement MakeResource(CloudNode resource)
    {
        return new ThreatElement(
            resource.ID,
            IsProcess(resource) ? ElementKind.Process : ElementKind.Store,
            resource.Name,
            ResourceTypes.GetFriendlyName(resource.GetSetting(SettingNames.ResourceType)),
            CloudIDs.GetContainer(resource.ID) ?? CloudIDs.RootScope
        );
    }

    private TrustBoundary MakeBoundary(string boundaryKey)
    {
        string name = boundaryKey switch
        {
            InternetBoundary => "Outside",
            TenantBoundary => "People and apps in Entra",
            CertificateBoundary => "App certificates",
            _ => _graph.GetName(boundaryKey),
        };
        return new TrustBoundary(boundaryKey, name);
    }

    private List<Threat> ListThreats(
        List<Threat> provenThreats,
        List<ThreatElement> elements,
        List<DataFlow> flows
    )
    {
        List<Threat> threats = [.. provenThreats];
        foreach (ThreatElement element in elements)
        {
            List<DataFlow> ownFlows = flows.Where(flow => flow.FromKey == element.Key).ToList();
            switch (element.Kind)
            {
                case ElementKind.Actor when element.Key != CloudIDs.Internet:
                    AddActorQuestions(threats, element, IsOnlyOpenedByCertificates(element.Key, elements));
                    break;
                case ElementKind.Certificate:
                    AddCertificateQuestions(threats, element);
                    break;
                case ElementKind.Process:
                    AddIdentityThreat(threats, element, ownFlows, elements);
                    AddProcessQuestions(threats, element);
                    break;
                case ElementKind.Store:
                    AddStoreQuestions(threats, element);
                    break;
            }
            AddMissingLogThreat(threats, element);
            AddUnknownNetworkQuestion(threats, element);
        }
        AddFlowQuestions(threats, flows, elements);
        return threats;
    }

    private static List<Threat> PutInOrder(List<Threat> threats)
    {
        List<Threat> ordered = threats
            .OrderByDescending(threat => threat.Severity ?? (Severity)(-1))
            .ThenBy(threat => threat.Category)
            .ThenBy(threat => threat.Title, StringComparer.OrdinalIgnoreCase)
            .ToList();
        for (int index = 0; index < ordered.Count; index++)
        {
            ordered[index].Number = index + 1;
        }
        return ordered;
    }

    private List<Threat> ListProvenThreats(
        CloudNode scope,
        List<ThreatElement> elements,
        List<string> allActors
    )
    {
        List<Threat> threats = [];
        foreach (Finding finding in _findings)
        {
            List<CloudNode> sharingApps = _graph.FindSharedCertificate(finding.NodeID)?.Apps ?? [];
            bool isAboutActor = sharingApps.Any(app => allActors.Contains(app.ID));
            ThreatElement? element = finding
                .RelatedIDs.Concat(sharingApps.Select(app => app.ID))
                .Select(subjectID => elements.Find(element => element.Key == subjectID))
                .FirstOrDefault(element => element != null);
            bool isInScope = IsInScope(finding, scope);
            // Someone in the diagram can also have a role elsewhere, and that is another model's threat.
            bool isOnlyAboutDrawnElement = finding.RelatedIDs.Count == 1;
            bool isRelevant = isInScope || isAboutActor || (element != null && isOnlyAboutDrawnElement);
            if (!isRelevant || IsToldByCertificates(finding))
            {
                continue;
            }
            bool isAboutSecret = finding.Key.StartsWith("app-long-lived:", StringComparison.Ordinal);
            threats.Add(
                new Threat(
                    element?.Key ?? scope.ID,
                    element?.Name ?? _graph.GetName(finding.RelatedIDs[0]),
                    GetCategory(finding),
                    finding.Severity,
                    isAboutSecret
                        ? $"{_graph.GetName(finding.NodeID)} has a client secret that lasts more than a year"
                        : finding.Title,
                    finding.Reason,
                    finding.Fix
                )
            );
        }
        return threats;
    }

    private static bool IsWayIn(Finding finding)
    {
        return finding.Area == FindingAreas.Paths;
    }

    private bool IsInScope(Finding finding, CloudNode scope)
    {
        if (IsWayIn(finding))
        {
            return finding.RelatedIDs.Any(subjectID =>
                _graph.Find(subjectID)?.Type == NodeTypes.Resource && _graph.IsWithin(subjectID, scope.ID)
            );
        }
        // Access given higher up counts here too, because it is inherited.
        string placeID = finding.RelatedIDs[^1];
        return _graph.GetScopeChain(scope.ID).Contains(placeID) || _graph.IsWithin(placeID, scope.ID);
    }

    /// Findings about an app's certificates move to the certificate itself.
    private bool IsToldByCertificates(Finding finding)
    {
        List<AppCredential> otherCredentials = _credentials
            .Where(credential =>
                credential.App.ID == finding.NodeID
                && credential.CredentialType != CredentialTypes.Certificate
            )
            .ToList();
        switch (finding.Key.Split(':')[0])
        {
            case "app-self-signed":
            case "app-unknown-ca":
                return true;
            case "app-long-lived":
                return !otherCredentials.Any(credential => credential.IsLongLived);
            case "app-expiring":
                return otherCredentials.Count == 0;
            default:
                return false;
        }
    }

    private List<Threat> ListCertificateThreats(AppCertificate certificate)
    {
        List<Threat> threats = [];
        foreach (Finding finding in _findings.Where(finding => certificate.IsUsedBy(finding.NodeID)))
        {
            string? problem = finding.Key.Split(':')[0] switch
            {
                "app-self-signed" when certificate.Credentials.Any(credential =>
                    credential.Certificate?.Origin == CertificateOrigin.SelfSigned
                ) => "is self-signed",
                "app-unknown-ca" when certificate.Credentials.Any(credential =>
                    credential.Certificate?.Origin == CertificateOrigin.UnknownCA
                ) => "comes from a CA you haven’t listed",
                "app-long-lived" when certificate.Credentials.Any(credential => credential.IsLongLived) =>
                    "lasts more than a year",
                "app-expiring" when IsToldByCertificates(finding) =>
                    $"expires on {certificate.Credentials[0].ExpiresOn:d MMM yyyy}, and the scan found nothing newer",
                _ => null,
            };
            string title = $"The certificate {certificate.Name} {problem}";
            // Two apps with the same certificate have the same problem only once.
            if (problem != null && !threats.Any(threat => threat.Title == title))
            {
                threats.Add(
                    new Threat(
                        certificate.Key,
                        certificate.Name,
                        GetCategory(finding),
                        finding.Severity,
                        title,
                        finding.Reason,
                        finding.Fix
                    )
                );
            }
        }
        return threats;
    }

    private Severity? GetHighestSeverity(AppCertificate certificate, List<Threat> certificateThreats)
    {
        return certificateThreats
            .Where(threat => threat.SubjectKey == certificate.Key)
            .Select(threat => threat.Severity)
            .Concat(
                _findings
                    .Where(finding => finding.NodeID == certificate.Key)
                    .Select(finding => (Severity?)finding.Severity)
            )
            .Max();
    }

    /// A certificate that didn't fit in the diagram still has its threats, shown on its app.
    private Threat AttachToDrawnElement(Threat threat, List<ThreatElement> elements)
    {
        if (elements.Any(element => element.Key == threat.SubjectKey))
        {
            return threat;
        }
        AppCertificate certificate = _certificates.First(certificate => certificate.Key == threat.SubjectKey);
        ThreatElement app = elements.First(element => certificate.IsUsedBy(element.Key));
        return new Threat(
            app.Key,
            app.Name,
            threat.Category,
            threat.Severity,
            threat.Title,
            threat.Reason,
            threat.Fix
        );
    }

    private bool IsOnlyOpenedByCertificates(string appID, List<ThreatElement> elements)
    {
        List<AppCredential> ownCredentials = _credentials
            .Where(credential => credential.App.ID == appID)
            .ToList();
        List<AppCertificate> ownCertificates = _certificates
            .Where(certificate => certificate.IsUsedBy(appID))
            .ToList();
        return ownCredentials.Count > 0
            && ownCredentials.All(credential => credential.CredentialType == CredentialTypes.Certificate)
            && ownCertificates.All(certificate => elements.Any(element => element.Key == certificate.Key));
    }

    private static ThreatCategory GetCategory(Finding finding)
    {
        string checkID = finding.Key.Split(':')[0];
        switch (checkID)
        {
            case "app-guest-owner":
            case "app-secret":
            case "app-self-signed":
            case "app-shared-certificate":
            case "app-long-lived":
            case "app-unknown-ca":
            case "data-storage-keys":
            case "data-local-keys":
            case "data-sql-passwords":
            case "data-aks-local":
            case "data-registry-admin":
            case "net-management-port":
            case "net-management-port-unknown":
            case "net-open-rule":
                return ThreatCategory.Spoofing;
            case "policy-not-enforced":
            case "policy-exemption-forever":
            case "subscription-ungrouped":
                return ThreatCategory.Tampering;
            case "data-old-tls":
            case "data-storage-anonymous":
            case "net-private-link-bypass":
            case "net-open-to-all":
            case "net-all-azure":
            case "net-subnet-no-rules":
                return ThreatCategory.InformationDisclosure;
            case "app-expiring":
            case "data-vault-purge":
            case "group-no-lock":
                return ThreatCategory.DenialOfService;
            default:
                return ThreatCategory.ElevationOfPrivilege;
        }
    }

    private void AddIdentityThreat(
        List<Threat> threats,
        ThreatElement process,
        List<DataFlow> ownFlows,
        List<ThreatElement> elements
    )
    {
        if (ownFlows.Count == 0)
        {
            return;
        }
        List<string> targets = ownFlows
            .Select(flow => elements.First(element => element.Key == flow.ToKey).Name)
            .ToList();
        CloudNode resource = _graph.Find(process.Key)!;
        bool isOpenToAnyone =
            CanReadNetworkOf(resource) && NetworkExposureFinder.Find(_graph, resource).IsOpenToAnyone;
        threats.Add(
            new Threat(
                process.Key,
                process.Name,
                ThreatCategory.ElevationOfPrivilege,
                isOpenToAnyone ? Severity.High : Severity.Medium,
                $"Whoever takes over {process.Name} also gets into {string.Join(", ", targets)}",
                $"Its managed identity holds that access, and any code on it can use the identity. {DescribeReach(resource)}",
                "Give the identity only the role it needs, on only the resource it needs."
            )
        );
    }

    private string DescribeReach(CloudNode resource)
    {
        if (!CanReadNetworkOf(resource))
        {
            return "EZCloudMap doesn’t read who can reach this type of resource.";
        }
        NetworkExposure exposure = NetworkExposureFinder.Find(_graph, resource);
        if (exposure.IsOpenToAnyone)
        {
            return "Anyone on the internet can reach it.";
        }
        if (!exposure.IsKnown)
        {
            return "Not all of its network settings were read, so more of the internet may reach it than shown here.";
        }
        if (!exposure.IsPublic)
        {
            return "The internet can’t reach it.";
        }
        // For a machine only the sign-in ports are checked. A web port can still be open to everyone.
        return ResourceTypes.Machines.Any(resource.IsResourceType)
            ? "It has a way in from outside. No sign-in port is open to everyone, but other ports are not checked."
            : $"From the internet, only {exposure.AllowedFrom} can reach it.";
    }

    private void AddMissingLogThreat(List<Threat> threats, ThreatElement element)
    {
        CloudNode? resource = _graph.Find(element.Key);
        bool needsLog = ResourceTypes.NeedsAccessLog.Contains(
            resource?.GetSetting(SettingNames.ResourceType) ?? ""
        );
        bool hasLog = resource != null && BlindSpotAnalyzer.LogsAccess(_graph, resource);
        bool wasRead = new ScanPlace(ScanAreas.Logging, element.Key).WasReadBy(_graph.Snapshot);
        if (needsLog && !hasLog && wasRead)
        {
            threats.Add(
                new Threat(
                    element.Key,
                    element.Name,
                    ThreatCategory.Repudiation,
                    Severity.Medium,
                    $"Nobody can see who used {element.Name}",
                    "Its access log is not sent anywhere.",
                    "Add a diagnostic setting that sends the access log to a workspace."
                )
            );
        }
    }

    private static void AddActorQuestions(
        List<Threat> threats,
        ThreatElement actor,
        bool isOnlyOpenedByCertificates
    )
    {
        bool isPerson = actor.Description is "User" or "Guest user" or "Group";
        // The same question is already asked about each of its certificates.
        if (!isOnlyOpenedByCertificates)
        {
            AddQuestion(threats, actor.Key, actor.Name, ThreatCategory.Spoofing,
                isPerson ? $"Could someone else sign in as {actor.Name}?" : $"Who can get hold of the credentials of {actor.Name}?",
                "A stolen sign-in gets everything this one can reach.",
                isPerson
                    ? "Require sign-in that can’t be phished, and check that no Conditional Access rule leaves it out."
                    : "Use a managed or federated identity where you can, and list who can read the credential.");
        }
        AddQuestion(threats, actor.Key, actor.Name, ThreatCategory.Repudiation,
            $"Would you notice {actor.Name} doing something unusual?",
            "A log that nobody looks at only helps after the damage is done.",
            "Write down what is normal, and add an alert for what isn’t.");
    }

    private static void AddCertificateQuestions(List<Threat> threats, ThreatElement certificate)
    {
        AddQuestion(threats, certificate.Key, certificate.Name, ThreatCategory.Spoofing,
            $"Where is the private key of the certificate {certificate.Name} kept, and who can read it?",
            "Whoever has the key can sign in as the app. The scan only sees the public part.",
            "Keep it where it can’t be copied out, such as a Key Vault key that isn’t exportable, and list who can use it.");
        AddQuestion(threats, certificate.Key, certificate.Name, ThreatCategory.DenialOfService,
            $"How would you replace the certificate {certificate.Name} if its key leaked?",
            "Removing it stops every app that uses it, so the new one has to be ready first.",
            "Write down the steps, and try them once before you need them.");
    }

    /// Without an arrow from the internet, a resource looks unreachable. Say so when nobody checked.
    private void AddUnknownNetworkQuestion(List<Threat> threats, ThreatElement element)
    {
        CloudNode? resource = _graph.Find(element.Key);
        bool isInsideScope = element.Kind is ElementKind.Process or ElementKind.Store;
        if (resource == null || !isInsideScope)
        {
            return;
        }
        NetworkExposure exposure = NetworkExposureFinder.Find(_graph, resource);
        if (CanReadNetworkOf(resource) && exposure.IsKnown)
        {
            return;
        }
        AddQuestion(threats, element.Key, element.Name, ThreatCategory.InformationDisclosure,
            $"Can the internet reach {element.Name}?",
            CanReadNetworkOf(resource)
                ? $"{exposure.AllowedFrom}."
                : "Not known, because EZCloudMap doesn’t read the network settings of this type of resource.",
            "Check its network settings in the Azure portal, and limit them to the addresses that need it.");
    }

    /// Being able to change settings isn't a flow of data, so it gets no arrow. Ask about it instead of
    /// leaving it out quietly.
    private void AddChangeQuestions(
        List<Threat> threats,
        List<DataFlow> allFlows,
        List<ThreatElement> elements
    )
    {
        foreach (ThreatElement element in elements)
        {
            List<string> names = allFlows
                .Where(flow => flow.ToKey == element.Key)
                .GroupBy(flow => flow.FromKey)
                .Where(ownFlows => ownFlows.All(flow => flow.Level == AccessLevel.Change))
                .Select(ownFlows => _graph.GetName(ownFlows.Key))
                .Order(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (names.Count == 0)
            {
                continue;
            }
            string shownNames = string.Join(", ", names.Take(MaxNamesInQuestion));
            string moreNames =
                names.Count > MaxNamesInQuestion ? $" and {names.Count - MaxNamesInQuestion} more" : "";
            AddQuestion(threats, element.Key, element.Name, ThreatCategory.Tampering,
                $"Should {shownNames}{moreNames} be able to change {element.Name}?",
                "This access is not drawn, because the scan found no direct way from it to the data. It can still change settings such as network rules.",
                "Remove the role where nobody needs it, or limit it to the resources it is for.");
        }
    }

    private static void AddProcessQuestions(List<Threat> threats, ThreatElement process)
    {
        AddQuestion(threats, process.Key, process.Name, ThreatCategory.Spoofing,
            $"Does {process.Name} check who is calling it?",
            "The scan sees the network around a service, not the sign-in inside it.",
            "Require sign-in for every call, also for calls from inside the network.");
        AddQuestion(threats, process.Key, process.Name, ThreatCategory.Tampering,
            $"Who can change the code that {process.Name} runs?",
            "Whoever controls the build or the deployment controls the service.",
            "Deploy only from a pipeline, and have someone review every change.");
        AddQuestion(threats, process.Key, process.Name, ThreatCategory.InformationDisclosure,
            $"Does {process.Name} write secrets or personal data to its logs?",
            "Logs are often easier to read than the data itself.",
            "Check a day of logs, and remove what shouldn’t be there.");
        AddQuestion(threats, process.Key, process.Name, ThreatCategory.DenialOfService,
            $"What happens when {process.Name} gets more traffic than it can take?",
            "The scan doesn’t know its limits or what depends on it.",
            "Set a limit per caller, and test what breaks first.");
    }

    private static void AddStoreQuestions(List<Threat> threats, ThreatElement store)
    {
        AddQuestion(threats, store.Key, store.Name, ThreatCategory.Tampering,
            $"Could you tell if someone changed data in {store.Name}?",
            "A quiet change can do more harm than a theft.",
            "Keep older versions or a change history that the writers can’t edit.");
        AddQuestion(threats, store.Key, store.Name, ThreatCategory.InformationDisclosure,
            $"What is the worst thing someone could read in {store.Name}?",
            "The scan doesn’t look at the data, so it can’t tell how much a leak would hurt.",
            "Write down what it holds, and compare that with who can reach it in the diagram.");
        AddQuestion(threats, store.Key, store.Name, ThreatCategory.DenialOfService,
            $"How long would it take to restore {store.Name}?",
            "Backups are not part of the scan.",
            "Restore it once as a test, and make sure an attacker couldn’t delete the backup too.");
    }

    private static void AddFlowQuestions(
        List<Threat> threats,
        List<DataFlow> flows,
        List<ThreatElement> elements
    )
    {
        foreach (DataFlow flow in flows.Where(flow => flow.IsFromInternet))
        {
            string targetName = elements.First(element => element.Key == flow.ToKey).Name;
            AddQuestion(threats, flow.Key, $"Flow {flow.Number}, Internet to {targetName}",
                ThreatCategory.InformationDisclosure,
                $"Is everything between the internet and {targetName} encrypted?",
                "This flow crosses networks you don’t control.",
                "Refuse connections without TLS 1.2 or newer.");
        }
    }

    private static void AddQuestion(
        List<Threat> threats,
        string subjectKey,
        string subjectName,
        ThreatCategory category,
        string title,
        string reason,
        string fix
    )
    {
        threats.Add(new Threat(subjectKey, subjectName, category, null, title, reason, fix));
    }
}
