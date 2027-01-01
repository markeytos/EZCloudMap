using System.Text.Json;
using System.Text.Json.Serialization;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Services;

[JsonSourceGenerationOptions(
    WriteIndented = false,
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    PropertyNameCaseInsensitive = true,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
)]
[JsonSerializable(typeof(Snapshot))]
public partial class SnapshotJsonContext : JsonSerializerContext { }

public static class SnapshotSerializer
{
    public static byte[] Serialize(Snapshot snapshot)
    {
        return JsonSerializer.SerializeToUtf8Bytes(
            snapshot,
            SnapshotJsonContext.Default.Snapshot
        );
    }

    public static async Task<Snapshot> DeserializeAsync(
        Stream snapshotStream,
        CancellationToken cancellationToken = default
    )
    {
        Snapshot? snapshot;
        try
        {
            snapshot = await JsonSerializer.DeserializeAsync(
                snapshotStream,
                SnapshotJsonContext.Default.Snapshot,
                cancellationToken
            );
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("This file is not an EZCloudMap snapshot.", ex);
        }
        ValidateSnapshot(snapshot);
        return snapshot!;
    }

    private static void ValidateSnapshot(Snapshot? snapshot)
    {
        if (
            snapshot?.Schema == null
            || snapshot.Nodes == null
            || snapshot.Edges == null
            || snapshot.Coverage == null
        )
        {
            throw new InvalidDataException("This file is not an EZCloudMap snapshot.");
        }
        if (!snapshot.Schema.StartsWith(Snapshot.SchemaFamily, StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "This snapshot was made by a version of EZCloudMap that this one can't read."
            );
        }
        bool hasBrokenNode = snapshot.Nodes.Any(node =>
            node?.ID == null || node.Type == null || node.Name == null
        );
        bool hasBrokenEdge = snapshot.Edges.Any(edge =>
            edge?.From == null || edge.To == null || edge.Kind == null || edge.Label == null
        );
        if (hasBrokenNode || hasBrokenEdge)
        {
            throw new InvalidDataException("This snapshot file is damaged.");
        }
    }
}
