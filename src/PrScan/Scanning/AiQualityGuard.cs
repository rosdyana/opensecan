using System.Text.RegularExpressions;
using PrScan.Git;

namespace PrScan.Scanning;

/// <summary>
/// Checks of quality findings that need the commit or the diff, so the synchronous validator cannot do them. A quality finding
/// that fails a check is dropped, not turned into an error: asking the model again would only invite a guess.
/// </summary>
public static partial class AiQualityGuard
{
    public const int MaxPerPart = 5;

    [GeneratedRegex(@"duplicat|re-?implement|copy[- ]of|copy[- ]?paste", RegexOptions.IgnoreCase)]
    private static partial Regex DuplicationWords();

    public static async Task<Submission> ApplyAsync(Submission s, IReadOnlyList<DiffFile> partFiles, ICodeReader reader, CancellationToken ct)
    {
        var added = partFiles.Where(f => !f.Binary && !f.Deleted)
            .GroupBy(f => f.Path, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.SelectMany(f => f.Hunks).SelectMany(h => h.Lines).Where(l => l.Kind == '+' && l.NewLine is not null).Select(l => l.NewLine!.Value).ToHashSet(), StringComparer.Ordinal);

        List<RawFinding> kept = [];
        var quality = 0;
        foreach (var f in s.Findings)
        {
            if (f.Category != "quality") { kept.Add(f.DuplicateOf is null ? f : f with { DuplicateOf = null }); continue; }
            if (!added.TryGetValue(f.File, out var lines) || !lines.Contains(f.Line)) continue; // only about lines the PR adds
            if (f.DuplicateOf is { } d)
            {
                if (d.File == f.File && d.Line == f.Line) continue; // the finding cannot be its own helper
                if ((await reader.ReadFileAsync(d.File, d.Line, d.Line, ct)).IsError) continue; // no such place in the commit
            }
            else if (DuplicationWords().IsMatch(f.Title)) continue; // a duplication claim must name the helper
            if (++quality > MaxPerPart) continue;
            kept.Add(f);
        }
        return s with { Findings = kept };
    }
}
