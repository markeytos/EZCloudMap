using System.Text;
using EZCloudMap.Core.Analysis;
using EZCloudMap.Core.Models;

namespace EZCloudMap.Core.Threats;

/// A Markdown file with a Mermaid diagram, which GitHub and Azure DevOps both draw.
public static class ThreatModelMarkdown
{
    private const string SpecialLetters = "\\`*_{}[]()<>#|!~$&@";

    private const string MarkdownMarks = ".)-+*#>";
    private const string InvisibleSpace = "\u200B";
    private const string UnbreakableSpace = "\u00A0";

    public static string Write(ThreatModel model)
    {
        StringBuilder text = new();
        text.Append($"# Threat model: {Escape(model.Scope.Name)}\n\n");
        text.Append($"Made by EZCloudMap from a scan on {model.ScannedAt:d MMM yyyy, HH:mm} UTC.\n\n");
        if (model.UnreadAreas.Count > 0)
        {
            text.Append($"**{Escape(model.DescribeUnread())}**\n\n");
        }
        if (model.HiddenCount > 0)
        {
            text.Append($"{model.HiddenCount} items are not drawn, to keep the diagram readable.\n\n");
        }
        AppendDiagram(text, model);
        List<ThreatElement> certificates = model
            .Elements.Where(element => element.Kind == ElementKind.Certificate)
            .ToList();
        if (certificates.Count > 0)
        {
            text.Append("## App certificates\n\n| Certificate | Details |\n|---|---|\n");
            certificates.ForEach(certificate =>
                text.Append($"| {Escape(certificate.Name)} | {Escape(certificate.Description)} |\n")
            );
            text.Append('\n');
        }
        AppendFlows(text, model);
        AppendProvenThreats(text, model);
        text.Append("\n## Questions to answer\n\nThe scan can’t know these. Fill in the last column together.\n\n");
        text.Append("| # | About | Category | Question | What helps | Answer |\n|---|---|---|---|---|---|\n");
        foreach (Threat threat in model.Threats.Where(threat => threat.IsQuestion))
        {
            text.Append(
                $"| {threat.Number} | {Escape(threat.SubjectName)} | {ThreatCategories.GetName(threat.Category)} | {Escape(threat.Title)} | {Escape(threat.Fix)} | |\n"
            );
        }
        return text.ToString();
    }

    private static void AppendFlows(StringBuilder text, ThreatModel model)
    {
        text.Append("## Flows\n\n");
        if (model.Flows.Count == 0)
        {
            text.Append($"{model.DescribeNoFlows()}\n");
            return;
        }
        text.Append("| # | From | To | What |\n|---|---|---|---|\n");
        foreach (DataFlow flow in model.Flows)
        {
            string from = Escape(model.GetElement(flow.FromKey).Name);
            string to = Escape(model.GetElement(flow.ToKey).Name);
            text.Append($"| {flow.Number} | {from} | {to} | {Escape(flow.Label)} |\n");
        }
    }

    private static void AppendProvenThreats(StringBuilder text, ThreatModel model)
    {
        text.Append("\n## Found by the scan\n\n");
        List<Threat> provenThreats = model.Threats.Where(threat => !threat.IsQuestion).ToList();
        if (provenThreats.Count == 0)
        {
            text.Append($"{model.DescribeNoThreats()}\n");
            return;
        }
        text.Append("| # | Severity | Category | Threat | Why | Fix |\n|---|---|---|---|---|---|\n");
        foreach (Threat threat in provenThreats)
        {
            text.Append(
                $"| {threat.Number} | {threat.Severity} | {ThreatCategories.GetName(threat.Category)} | {Escape(threat.Title)} | {Escape(threat.Reason)} | {Escape(threat.Fix)} |\n"
            );
        }
    }

    private static void AppendDiagram(StringBuilder text, ThreatModel model)
    {
        Dictionary<string, string> shortKeys = model
            .Elements.Select((element, index) => KeyValuePair.Create(element.Key, $"e{index}"))
            .ToDictionary();
        text.Append("```mermaid\nflowchart LR\n");
        for (int index = 0; index < model.Boundaries.Count; index++)
        {
            TrustBoundary boundary = model.Boundaries[index];
            text.Append($"  subgraph b{index}[\"{EscapeForMermaid(boundary.Name)}\"]\n");
            foreach (ThreatElement element in model.Elements.Where(element => element.BoundaryKey == boundary.Key))
            {
                string label = $"\"{EscapeForMermaid(element.Name)}<br/>{EscapeForMermaid(element.Description)}\"";
                string shape = element.Kind switch
                {
                    ElementKind.Process => $"([{label}])",
                    ElementKind.Store => $"[({label})]",
                    ElementKind.Certificate => $"{{{{{label}}}}}",
                    _ => $"[{label}]",
                };
                text.Append($"    {shortKeys[element.Key]}{shape}\n");
            }
            text.Append("  end\n");
        }
        foreach (DataFlow flow in model.Flows)
        {
            string label = EscapeForMermaid($"{flow.Number}: {flow.Label}");
            text.Append($"  {shortKeys[flow.FromKey]} -->|\"{label}\"| {shortKeys[flow.ToKey]}\n");
        }
        text.Append("```\n\n");
    }

    // Names come from the tenant. Without this, one could add a link or an image to the page. GitHub
    // also turns plain web addresses into links, so those are broken up. A sign-in name can still
    // become a mail link.
    private static string Escape(string name)
    {
        StringBuilder escaped = new();
        for (int index = 0; index < name.Length; index++)
        {
            char letter = name[index];
            bool isInsideWord = index + 1 < name.Length && !char.IsWhiteSpace(name[index + 1]);
            if (char.IsControl(letter))
            {
                escaped.Append(' ');
                continue;
            }
            if (SpecialLetters.Contains(letter) || (letter is ':' or '.' && isInsideWord))
            {
                escaped.Append('\\');
            }
            escaped.Append(letter);
        }
        return escaped.ToString();
    }

    private static string EscapeForMermaid(string name)
    {
        StringBuilder escaped = new();
        // Some versions of Mermaid read a label as Markdown, and show an error instead of a link, or of
        // a list, heading or quote at the start. Spaces nobody sees keep the label plain text.
        string label = name.Trim()
            .Replace("@", "@" + InvisibleSpace)
            .Replace("://", ":" + InvisibleSpace + "//")
            .Replace("www.", "www." + InvisibleSpace, StringComparison.OrdinalIgnoreCase);
        int firstSpace = label.IndexOf(' ');
        if (firstSpace > 0 && MarkdownMarks.Contains(label[firstSpace - 1]))
        {
            label = label[..firstSpace] + UnbreakableSpace + label[(firstSpace + 1)..];
        }
        foreach (char letter in label)
        {
            bool isPlain = char.IsLetterOrDigit(letter) || " .,-_/:".Contains(letter);
            escaped.Append(
                isPlain ? letter.ToString()
                : char.IsControl(letter) ? " "
                : $"#{(int)letter};"
            );
        }
        return escaped.ToString();
    }
}
