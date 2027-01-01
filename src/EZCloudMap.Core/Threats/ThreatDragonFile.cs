using System.Text.Json.Nodes;
using EZCloudMap.Core.Analysis;

namespace EZCloudMap.Core.Threats;

/// Writes a file that OWASP Threat Dragon can open, so people can move things around, add what the
/// scan can't see, and record their decisions. Format: threat-dragon-v2.schema.json.
public static class ThreatDragonFile
{
    private const string FormatVersion = "2.3.0";
    private const string ThreatColor = "red";
    private const string PlainColor = "#333333";

    public static string Write(ThreatModel model)
    {
        JsonArray cells = [];
        Dictionary<string, string> cellIDs = model
            .Elements.Select(element => KeyValuePair.Create(element.Key, Guid.NewGuid().ToString()))
            .ToDictionary();
        foreach (TrustBoundary boundary in model.Boundaries)
        {
            cells.Add((JsonNode)MakeBoundary(boundary));
        }
        foreach (ThreatElement element in model.Elements)
        {
            cells.Add((JsonNode)MakeElement(model, element, cellIDs[element.Key]));
        }
        foreach (DataFlow flow in model.Flows)
        {
            cells.Add((JsonNode)MakeFlow(model, flow, cellIDs));
        }
        cells.Add((JsonNode)MakeScopeNote(model));
        JsonObject file = new()
        {
            ["version"] = FormatVersion,
            ["summary"] = new JsonObject
            {
                ["title"] = $"Threat model: {model.Scope.Name}",
                ["owner"] = "",
                ["description"] =
                    $"Made by EZCloudMap from a scan on {model.ScannedAt:d MMM yyyy, HH:mm} UTC."
                    + DescribeGaps(model),
                ["id"] = 0,
            },
            ["detail"] = new JsonObject
            {
                ["contributors"] = new JsonArray(),
                ["diagrams"] = new JsonArray(
                    new JsonObject
                    {
                        ["id"] = 0,
                        ["title"] = model.Scope.Name,
                        ["diagramType"] = "STRIDE",
                        ["placeholder"] = "",
                        ["thumbnail"] = "./public/content/images/thumbnail.stride.jpg",
                        ["version"] = FormatVersion,
                        ["cells"] = cells,
                    }
                ),
                ["diagramTop"] = 1,
                ["reviewer"] = "",
                ["threatTop"] = model.Threats.Count,
            },
        };
        return file.ToJsonString();
    }

    private static JsonObject MakeBoundary(TrustBoundary boundary)
    {
        return new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString(),
            ["shape"] = "trust-boundary-box",
            ["zIndex"] = -1,
            ["visible"] = true,
            ["position"] = MakePosition(boundary.Left, boundary.Top),
            ["size"] = MakeSize(boundary.Width, boundary.Height),
            ["attrs"] = new JsonObject { ["label"] = new JsonObject { ["text"] = boundary.Name } },
            ["data"] = new JsonObject
            {
                ["type"] = "tm.BoundaryBox",
                ["name"] = boundary.Name,
                ["description"] = "",
                ["isTrustBoundary"] = true,
                ["hasOpenThreats"] = false,
            },
        };
    }

    private static JsonObject MakeElement(ThreatModel model, ThreatElement element, string cellID)
    {
        // Threat Dragon only knows actors, processes and stores.
        ElementKind dragonKind =
            element.Kind == ElementKind.Certificate ? ElementKind.Actor : element.Kind;
        JsonArray threats = MakeThreats(model, element.Key);
        JsonObject stroke = MakeStroke(threats.Count > 0);
        JsonObject attributes = new() { ["text"] = new JsonObject { ["text"] = element.Name } };
        if (element.Kind == ElementKind.Store)
        {
            attributes["topLine"] = stroke;
            attributes["bottomLine"] = MakeStroke(threats.Count > 0);
        }
        else
        {
            attributes["body"] = stroke;
        }
        return new JsonObject
        {
            ["id"] = cellID,
            ["shape"] = dragonKind.ToString().ToLowerInvariant(),
            ["zIndex"] = 1,
            ["visible"] = true,
            ["position"] = MakePosition(element.Left, element.Top),
            ["size"] = MakeSize(ThreatModelLayout.ElementWidth, ThreatModelLayout.ElementHeight),
            ["attrs"] = attributes,
            ["data"] = new JsonObject
            {
                ["type"] = "tm." + dragonKind,
                ["name"] = element.Name,
                ["description"] = element.Description,
                ["outOfScope"] = false,
                ["reasonOutOfScope"] = "",
                ["isTrustBoundary"] = false,
                ["hasOpenThreats"] = threats.Count > 0,
                ["threats"] = threats,
            },
        };
    }

    private static JsonObject MakeFlow(
        ThreatModel model,
        DataFlow flow,
        Dictionary<string, string> cellIDs
    )
    {
        JsonArray threats = MakeThreats(model, flow.Key);
        string name = $"{flow.Number}. {flow.Label}";
        return new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString(),
            ["shape"] = "flow",
            ["zIndex"] = 10,
            ["width"] = 200,
            ["height"] = 100,
            ["connector"] = "smooth",
            ["source"] = new JsonObject { ["cell"] = cellIDs[flow.FromKey] },
            ["target"] = new JsonObject { ["cell"] = cellIDs[flow.ToKey] },
            ["vertices"] = new JsonArray(),
            ["attrs"] = new JsonObject
            {
                ["line"] = new JsonObject
                {
                    ["stroke"] = threats.Count > 0 ? ThreatColor : PlainColor,
                    ["targetMarker"] = new JsonObject { ["name"] = "block" },
                    ["sourceMarker"] = new JsonObject { ["name"] = "" },
                    ["strokeDasharray"] = null,
                },
            },
            ["labels"] = new JsonArray(MakeFlowLabel(name)),
            ["data"] = new JsonObject
            {
                ["type"] = "tm.Flow",
                ["name"] = name,
                ["description"] = "",
                ["outOfScope"] = false,
                ["reasonOutOfScope"] = "",
                ["isBidirectional"] = false,
                ["isEncrypted"] = false,
                ["isPublicNetwork"] = flow.IsFromInternet,
                ["isTrustBoundary"] = false,
                ["protocol"] = "",
                ["hasOpenThreats"] = threats.Count > 0,
                ["threats"] = threats,
            },
        };
    }

    private static JsonObject MakeFlowLabel(string name)
    {
        return new JsonObject
        {
            ["markup"] = new JsonArray(
                new JsonObject { ["tagName"] = "ellipse", ["selector"] = "labelBody" },
                new JsonObject { ["tagName"] = "text", ["selector"] = "labelText" }
            ),
            ["attrs"] = new JsonObject
            {
                ["labelText"] = new JsonObject
                {
                    ["text"] = name,
                    ["textAnchor"] = "middle",
                    ["textVerticalAnchor"] = "middle",
                },
                ["labelBody"] = new JsonObject
                {
                    ["ref"] = "labelText",
                    ["refRx"] = "50%",
                    ["refRy"] = "60%",
                    ["fill"] = "#fff",
                    ["strokeWidth"] = 0,
                },
            },
            ["position"] = 0.5,
        };
    }

    /// Threats about the whole scope have no box of their own, so they get listed in a note.
    private static JsonObject MakeScopeNote(ThreatModel model)
    {
        List<string> lines = model
            .Threats.Where(threat => threat.SubjectKey == model.Scope.ID)
            .Select(threat => $"{threat.Severity?.ToString() ?? "Question"}: {threat.Title}")
            .Prepend($"About {model.Scope.Name} as a whole." + DescribeGaps(model))
            .ToList();
        string text = string.Join("\n", lines);
        int bottom = model.Boundaries.Max(boundary => boundary.Top + boundary.Height);
        return new JsonObject
        {
            ["id"] = Guid.NewGuid().ToString(),
            ["shape"] = "td-text-block",
            ["zIndex"] = 1,
            ["visible"] = true,
            ["position"] = MakePosition(20, bottom + 30),
            ["size"] = MakeSize(700, 20 + lines.Count * 18),
            ["attrs"] = new JsonObject { ["text"] = new JsonObject { ["text"] = text } },
            ["data"] = new JsonObject
            {
                ["type"] = "tm.Text",
                ["name"] = text,
                ["hasOpenThreats"] = false,
            },
        };
    }

    private static string DescribeGaps(ThreatModel model)
    {
        string unread = model.UnreadAreas.Count == 0 ? "" : " " + model.DescribeUnread();
        string hidden =
            model.HiddenCount == 0
                ? ""
                : $" {model.HiddenCount} items are not drawn, to keep the diagram readable.";
        return unread + hidden;
    }

    private static JsonArray MakeThreats(ThreatModel model, string subjectKey)
    {
        JsonArray threats = [];
        foreach (Threat threat in model.Threats.Where(threat => threat.SubjectKey == subjectKey))
        {
            threats.Add(
                (JsonNode)new JsonObject
                {
                    ["id"] = Guid.NewGuid().ToString(),
                    ["number"] = threat.Number,
                    ["title"] = threat.Title,
                    ["status"] = "Open",
                    ["severity"] = GetSeverityName(threat.Severity),
                    ["type"] = ThreatCategories.GetName(threat.Category),
                    ["description"] = threat.Reason,
                    ["mitigation"] = threat.Fix,
                    ["modelType"] = "STRIDE",
                    ["score"] = "",
                }
            );
        }
        return threats;
    }

    private static string GetSeverityName(Severity? severity)
    {
        return severity == null ? "TBD" : severity.Value.ToString();
    }

    private static JsonObject MakeStroke(bool hasThreats)
    {
        return new JsonObject
        {
            ["stroke"] = hasThreats ? ThreatColor : PlainColor,
            ["strokeWidth"] = hasThreats ? 2.5 : 1.5,
            ["strokeDasharray"] = null,
        };
    }

    private static JsonObject MakePosition(int left, int top)
    {
        return new JsonObject { ["x"] = left, ["y"] = top };
    }

    private static JsonObject MakeSize(int width, int height)
    {
        return new JsonObject { ["width"] = width, ["height"] = height };
    }
}
