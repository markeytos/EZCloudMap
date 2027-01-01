namespace EZCloudMap.Core.Threats;

/// Places boxes so that the dashboard and the exported files show the same picture.
public static class ThreatModelLayout
{
    public const int ElementWidth = 180;
    public const int ElementHeight = 54;
    private const int RowHeight = 112;
    private const int ActorRowHeight = 78;
    private const int Padding = 20;
    private const int TitleHeight = 34;
    private const int ScopeLeft = 480;
    private const int StoreOffset = 360;
    private const int CertificateColumnWidth = 320;

    public static void Apply(List<ThreatElement> elements, List<TrustBoundary> boundaries)
    {
        int actorTop = Padding;
        int scopeTop = Padding;
        bool hasCertificates = elements.Any(element => element.Kind == ElementKind.Certificate);
        int actorLeft = Padding + (hasCertificates ? CertificateColumnWidth : 0);
        int scopeLeft = actorLeft - Padding + ScopeLeft;
        foreach (TrustBoundary boundary in boundaries)
        {
            List<ThreatElement> members = elements
                .Where(element => element.BoundaryKey == boundary.Key)
                .ToList();
            if (members.All(member => member.Kind == ElementKind.Certificate))
            {
                PlaceBox(boundary, members, Padding, Padding);
                continue;
            }
            if (members.All(member => member.Kind == ElementKind.Actor))
            {
                PlaceBox(boundary, members, actorLeft, actorTop);
                actorTop += boundary.Height + Padding;
                continue;
            }
            List<ThreatElement> processes = members
                .Where(member => member.Kind == ElementKind.Process)
                .ToList();
            List<ThreatElement> stores = members.Where(member => member.Kind == ElementKind.Store).ToList();
            boundary.Left = scopeLeft;
            boundary.Top = scopeTop;
            PlaceColumn(processes, scopeLeft + Padding, scopeTop + TitleHeight, RowHeight);
            // Stores sit half a row lower, so a line to a store passes between the services.
            PlaceColumn(
                stores,
                scopeLeft + Padding + StoreOffset,
                scopeTop + TitleHeight + RowHeight / 2,
                RowHeight
            );
            int rowCount = Math.Max(processes.Count, stores.Count);
            boundary.Width = StoreOffset + ElementWidth + Padding * 2;
            boundary.Height = TitleHeight + rowCount * RowHeight + Padding / 2;
            scopeTop += boundary.Height + Padding;
        }
    }

    private static void PlaceBox(TrustBoundary boundary, List<ThreatElement> members, int left, int top)
    {
        boundary.Left = left;
        boundary.Top = top;
        boundary.Width = ElementWidth + Padding * 2;
        boundary.Height = TitleHeight + members.Count * ActorRowHeight;
        PlaceColumn(members, left + Padding, top + TitleHeight, ActorRowHeight);
    }

    private static void PlaceColumn(List<ThreatElement> members, int left, int top, int rowHeight)
    {
        for (int index = 0; index < members.Count; index++)
        {
            members[index].Left = left;
            members[index].Top = top + index * rowHeight;
        }
    }
}
