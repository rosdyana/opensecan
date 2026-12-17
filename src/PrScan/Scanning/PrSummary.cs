using System.Text;

namespace PrScan.Scanning;

/// <summary>What the PR summary is made of: one entry per change or risky area, tied to a file so an incremental scan can refresh it by file.</summary>
public sealed record SummaryItem(string Kind, string File, string Text)
{
    public const string Change = "change", Risk = "risk";
}

/// <summary>
/// Builds the PR summary of the whole pull request from entries per file: the entries of files that were not reviewed again are
/// kept from the earlier scan, the entries of reviewed files come from this scan. Parts that ran in parallel are merged in file
/// order, so timing never changes the text.
/// </summary>
public static class PrSummary
{
    public const int MaxChanges = 12, MaxRisks = 8;

    // Only the entries of the earlier scan that belong to a carried file survive.
    public static List<SummaryItem> Combine(IEnumerable<SummaryItem> carried, IReadOnlySet<string> carriedFiles, ReviewResult fresh)
    {
        IEnumerable<SummaryItem> all = carried.Where(i => carriedFiles.Contains(i.File))
            .Concat(fresh.Changes.Select(c => new SummaryItem(SummaryItem.Change, c.File, c.Text)))
            .Concat(fresh.Risks.Select(c => new SummaryItem(SummaryItem.Risk, c.File, c.Text)));
        List<SummaryItem> result = [];
        foreach (var (kind, max) in new[] { (SummaryItem.Change, MaxChanges), (SummaryItem.Risk, MaxRisks) })
        {
            HashSet<string> seen = [];
            // Stable sort: entries of one file keep the order the model gave them.
            var ordered = all.Where(i => i.Kind == kind).Select((i, n) => (i, n)).OrderBy(x => x.i.File, StringComparer.Ordinal).ThenBy(x => x.n).Select(x => x.i);
            foreach (var i in ordered)
            {
                // A change is the same wherever it is attributed; a risk is the same only for the same file.
                var key = (kind == SummaryItem.Risk ? i.File + "\0" : "") + Anchoring.NormalizeLine(i.Text).ToLowerInvariant();
                if (seen.Add(key) && seen.Count <= max) result.Add(i);
            }
        }
        return result;
    }

    /// <summary>Plain text for the scan record, the summary comment and the report. The comment neutralizes it like every model text.</summary>
    public static string Render(IReadOnlyList<SummaryItem> items)
    {
        var changes = items.Where(i => i.Kind == SummaryItem.Change).ToList();
        var risks = items.Where(i => i.Kind == SummaryItem.Risk).ToList();
        if (changes.Count + risks.Count == 0) return "";
        var sb = new StringBuilder();
        if (changes.Count > 0)
        {
            sb.Append("What changed:\n");
            foreach (var c in changes) sb.Append("- ").Append(c.File).Append(": ").Append(Line(c.Text)).Append('\n');
        }
        sb.Append(changes.Count > 0 ? "\n" : "").Append("Risky areas:");
        if (risks.Count == 0) sb.Append(" none noted\n");
        else
        {
            sb.Append('\n');
            foreach (var r in risks) sb.Append("- ").Append(r.File).Append(": ").Append(Line(r.Text)).Append('\n');
        }
        return sb.ToString().TrimEnd();
    }

    private static string Line(string s) => s.ReplaceLineEndings(" ");
}
