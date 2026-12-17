using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>Runs the code rules or the config rules (one instance each) over the added lines of the PR's text files.</summary>
public sealed class RuleScanner(RuleCatalog catalog, string id, string label) : IScanner
{
    private const int MaxPerFile = 50;

    public string Id => id;
    public string Label => label;

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        List<ScannerFinding> findings = [];
        HashSet<string> unscanned = new(StringComparer.Ordinal);
        List<Skipped> skipped = [];
        var known = new KnownProblems((path, lb, ct2) =>
            [.. catalog.Evaluate(id, path, lb.Lines, _ => true, ct2).Select(h => KnownProblems.Key(h.Rule.Id, lb.Lines[h.Line - 1]))]);

        foreach (var f in input.Files)
        {
            ct.ThrowIfCancellationRequested();
            if (input.SkippedByRules(f.Path)) continue;
            // Cheap check first: most files have no rule for them, and then nothing is read.
            var language = FileKinds.Language(f.Path);
            if (!catalog.Rules.Any(r => r.Scanner == id && r.AppliesTo(f.Path, language))) continue;

            var lf = await input.Loader.LoadAsync(f, ct);
            if (lf.KeepOpen) unscanned.Add(f.Path);
            if (lf.NotScannedReason is { } why) skipped.Add(new Skipped(f.Path, $"not scanned by the {label} scanner: {why}"));
            if (lf.Status != LoadStatus.Ok) continue;

            var hits = catalog.Evaluate(id, f.Path, lf.Lines, _ => true, ct).Select(h => (h.Rule, h.Line, Key: KnownProblems.Key(h.Rule.Id, lf.Lines[h.Line - 1]))).ToList();
            var addedHits = hits.Where(h => lf.IsAdded(h.Line)).ToList();
            if (addedHits.Count == 0) continue;

            // A line the PR only edited or moved, which the same rule already matched in the earlier version of this file (or in a file the
            // PR deleted), is not new.
            var added = await known.NewOnlyAsync(input, f, [.. addedHits.Select(h => (h, h.Key))], [.. hits.Where(h => !lf.IsAdded(h.Line)).Select(h => h.Key)], ct);

            List<ScannerFinding> here = [];
            foreach (var (rule, line, _) in added)
            {
                var raw = lf.Lines[line - 1];
                // The identity is the normalized line with secrets replaced, so it never holds a secret (not even hashed).
                here.Add(new ScannerFinding(rule.Id, rule.Severity, rule.Category, f.Path, line, rule.Title, rule.Message, rule.Fix,
                    SecretRedactor.RedactLine(raw), Anchoring.NormalizeLine(SecretRedactor.RedactLine(raw, 2000)), Anchored: true));
            }
            findings.AddRange(FindingCap.Apply(f.Path, label, here, MaxPerFile, skipped, unscanned));
        }
        return new ScannerResult(findings, unscanned, skipped);
    }
}
