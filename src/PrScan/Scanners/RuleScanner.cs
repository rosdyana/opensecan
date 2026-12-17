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
        Dictionary<string, int>? deleted = null; // what files that this PR deleted matched; built only when needed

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

            var hits = catalog.Evaluate(id, f.Path, lf.Lines, _ => true, ct).Select(h => (h.Rule, h.Line, Key: Key(h.Rule, lf.Lines[h.Line - 1]))).ToList();
            var added = hits.Where(h => lf.IsAdded(h.Line)).ToList();
            if (added.Count == 0) continue;

            // A line the PR only edited or moved, which the same rule already matched in the earlier version of this file (or in a file the
            // PR deleted), is not new. Copies are counted: adding a second copy of a flagged line still reports one.
            if (f.Status != 'A')
            {
                var same = await CountsAsync(input, f.Path, ct);
                foreach (var h in hits.Where(h => !lf.IsAdded(h.Line))) Use(same, h.Key);
                added = [.. added.Where(h => !Use(same, h.Key))];
            }
            if (added.Count > 0)
            {
                deleted ??= await DeletedCountsAsync(input, ct);
                added = [.. added.Where(h => !Use(deleted, h.Key))];
            }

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

    private static string Key(Rule rule, string raw) => rule.Id + "\0" + Anchoring.NormalizeLine(SecretRedactor.RedactLine(raw, 2000));

    private static bool Use(Dictionary<string, int> counts, string key)
    {
        if (!counts.TryGetValue(key, out var n) || n <= 0) return false;
        counts[key] = n - 1;
        return true;
    }

    private async Task<Dictionary<string, int>> CountsAsync(ScanInput input, string path, CancellationToken ct)
    {
        Dictionary<string, int> counts = [];
        var lb = await input.Loader.LoadBaseAsync(path, ct);
        if (lb.Status != LoadStatus.Ok) return counts;
        foreach (var (rule, line) in catalog.Evaluate(id, path, lb.Lines, _ => true, ct))
        {
            var k = Key(rule, lb.Lines[line - 1]);
            counts[k] = counts.GetValueOrDefault(k) + 1;
        }
        return counts;
    }

    private async Task<Dictionary<string, int>> DeletedCountsAsync(ScanInput input, CancellationToken ct)
    {
        Dictionary<string, int> all = [];
        foreach (var e in input.Earlier.Where(e => e.Status == 'D' && !input.SkippedByRules(e.Path)))
            foreach (var (k, n) in await CountsAsync(input, e.Path, ct)) all[k] = all.GetValueOrDefault(k) + n;
        return all;
    }
}
