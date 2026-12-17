using PrScan.Quality;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>
/// The built-in quality and slop rules (F72, F73) over the added lines of the PR's JavaScript, TypeScript, C# and Python files. Findings
/// have the category quality: they never fail a PR unless the repository opts in, and only the most serious get a comment (F75, F76).
/// </summary>
public sealed class QualityScanner : IScanner
{
    public const string ScannerId = "quality";
    private const int MaxPerFile = 50;

    // The per-rule limit would hide hits silently: one past it would look fixed. FindingCap below cuts with a note and keeps findings open.
    private static readonly QualityLimits Unlimited = new() { MaxResultsPerRule = 100_000 };

    public string Id => ScannerId;
    public string Label => "quality rules";

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        List<ScannerFinding> findings = [];
        HashSet<string> unscanned = new(StringComparer.Ordinal);
        List<Skipped> skipped = [];
        var known = new KnownProblems((path, lb, ct2) => KeysOf(path, lb, Unlimited, null, ct2));

        foreach (var f in input.Files)
        {
            ct.ThrowIfCancellationRequested();
            if (input.SkippedByRules(f.Path) || QualityAnalyzer.LanguageOf(f.Path) is null) continue; // not a language the rules know: nothing to say

            var lf = await input.Loader.LoadAsync(f, ct);
            if (lf.KeepOpen) unscanned.Add(f.Path);
            if (lf.NotScannedReason is { } why) skipped.Add(new Skipped(f.Path, $"not scanned by the quality rules: {why}"));
            if (lf.Status != LoadStatus.Ok) continue;

            var addedLines = AddedSet(lf);
            if (addedLines.Count == 0) continue;
            var outcome = QualityAnalyzer.Analyze(f.Path, string.Join('\n', lf.Lines), addedLines, Unlimited, ct);
            if (!outcome.Analyzed)
            {
                // A generated file is nobody's code: a normal skip. Anything else is a file the rules could not judge, so its findings stay open.
                if (outcome.NotAnalyzed == "generated file") skipped.Add(new Skipped(f.Path, "not scanned by the quality rules: generated file"));
                else
                {
                    unscanned.Add(f.Path);
                    skipped.Add(new Skipped(f.Path, $"not scanned by the quality rules: {outcome.NotAnalyzed}"));
                }
                continue;
            }
            if (outcome.Results.Count == 0) continue;

            var hits = outcome.Results.Select(r => (Result: r, Key: KnownProblems.Key(r.RuleId, lf.Lines[r.Line - 1]))).ToList();
            var fresh = hits;
            if (f.Status != 'A')
            {
                // Hits on lines the PR did not touch use up the earlier matches first, like in the code rules.
                var onOtherLines = KeysOf(f.Path, lf, Unlimited, line => !addedLines.Contains(line), ct);
                var kept = await known.NewOnlyAsync(input, f, hits.Select(h => (h.Result, h.Key)).ToList(), onOtherLines, ct);
                fresh = [.. hits.Where(h => kept.Contains(h.Result))];
            }

            List<ScannerFinding> here = [];
            foreach (var (r, _) in fresh)
            {
                var raw = lf.Lines[r.Line - 1];
                here.Add(new ScannerFinding(r.RuleId, r.Severity == QualitySeverity.Medium ? "medium" : "low", Gate.QualityCategory, f.Path, r.Line,
                    r.Title, r.Message, r.Fix, SecretRedactor.RedactLine(raw), Anchoring.NormalizeLine(SecretRedactor.RedactLine(raw, 2000)), Anchored: true));
            }
            findings.AddRange(FindingCap.Apply(f.Path, Label, here, MaxPerFile, skipped, unscanned));
        }
        return new ScannerResult(findings, unscanned, skipped);
    }

    private static HashSet<int> AddedSet(LoadedFile lf)
    {
        HashSet<int> set = [];
        for (var i = 1; i <= lf.Lines.Length; i++)
            if (lf.IsAdded(i)) set.Add(i);
        return set;
    }

    /// <summary>The identities of every quality hit in one version of a file (optionally only on some lines).</summary>
    private static IReadOnlyList<string> KeysOf(string path, LoadedFile file, QualityLimits limits, Func<int, bool>? onLine, CancellationToken ct)
    {
        var all = Enumerable.Range(1, file.Lines.Length).ToHashSet();
        var o = QualityAnalyzer.Analyze(path, string.Join('\n', file.Lines), all, limits, ct);
        if (!o.Analyzed) return [];
        return [.. o.Results.Where(r => onLine?.Invoke(r.Line) ?? true).Select(r => KnownProblems.Key(r.RuleId, file.Lines[r.Line - 1]))];
    }
}
