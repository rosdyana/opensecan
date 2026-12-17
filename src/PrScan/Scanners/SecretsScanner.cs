using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>
/// Finds secrets in every added or modified text file of the PR, lock files and generated code included. Added lines give findings
/// that count; secrets that were already in a touched file are listed as report-only. The value of a secret is never stored or shown.
/// </summary>
public sealed class SecretsScanner(ScannerKey key) : IScanner
{
    public const string ScannerId = "secrets";
    private const int MaxNewPerFile = 50, MaxExistingPerFile = 20;

    public string Id => ScannerId;
    public string Label => "secrets";

    /// <summary>A finding with what is needed to describe it again when it turns out to be an old one. The value itself is never kept.</summary>
    private sealed record Cand(ScannerFinding F, string Label, string Preview);

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        List<ScannerFinding> findings = [];
        HashSet<string> unscanned = new(StringComparer.Ordinal);
        List<Skipped> skipped = [];
        List<(string Path, List<Cand> Found)> perFile = [];

        foreach (var f in input.Files)
        {
            ct.ThrowIfCancellationRequested();
            var lf = await input.Loader.LoadAsync(f, ct);
            if (lf.KeepOpen) unscanned.Add(f.Path);
            if (lf.NotScannedReason is { } why) skipped.Add(new Skipped(f.Path, $"not scanned by the secrets scanner: {why}"));
            if (lf.Status != LoadStatus.Ok) continue;
            perFile.Add((f.Path, ScanFile(f.Path, lf, asBase: false, ct)));
        }

        // A secret that the PR only edited or moved was in the code before it. Count what the earlier versions of changed or deleted
        // files hold (by the keyed hash of the value), use up the copies that stayed where they were, and give what is left to added lines.
        Dictionary<string, int> before = [];
        if (perFile.Any(x => x.Found.Any(c => !c.F.Existing)))
        {
            foreach (var e in input.Earlier)
            {
                ct.ThrowIfCancellationRequested();
                var lb = await input.Loader.LoadBaseAsync(e.Path, ct);
                if (lb.Status != LoadStatus.Ok) continue;
                foreach (var c in ScanFile(e.Path, lb, asBase: true, ct)) before[c.F.Basis] = before.GetValueOrDefault(c.F.Basis) + 1;
            }
            foreach (var (_, found) in perFile)
                foreach (var c in found.Where(c => c.F.Existing))
                    if (before.TryGetValue(c.F.Basis, out var n) && n > 0) before[c.F.Basis] = n - 1;
            foreach (var (_, found) in perFile)
                for (var i = 0; i < found.Count; i++)
                {
                    var c = found[i];
                    if (c.F.Existing || !before.TryGetValue(c.F.Basis, out var n) || n <= 0) continue;
                    before[c.F.Basis] = n - 1;
                    found[i] = c with { F = c.F with { Existing = true, Anchored = false, Body = Body(c.F.RuleId, c.Label, c.Preview, existing: true) } };
                }
        }

        foreach (var (path, found) in perFile)
        {
            var added = found.Where(x => !x.F.Existing).Select(x => x.F).ToList();
            var existing = found.Where(x => x.F.Existing).Select(x => x.F).ToList();
            findings.AddRange(FindingCap.Apply(path, "secrets", added, MaxNewPerFile, skipped, unscanned));
            findings.AddRange(FindingCap.Apply(path, "secrets", existing, MaxExistingPerFile, skipped, unscanned));
        }
        return new ScannerResult(findings, unscanned, skipped);
    }

    private List<Cand> ScanFile(string path, LoadedFile lf, bool asBase, CancellationToken ct)
    {
        List<Cand> found = [];
        var lines = lf.Lines;
        for (var i = 0; i < lines.Length; i++)
        {
            if ((i & 255) == 0) ct.ThrowIfCancellationRequested();
            var line = lines[i];
            if (line.Length < 8) continue;
            var existing = asBase || !lf.IsAdded(i + 1);

            var begin = SecretDetectors.BeginRx.Match(line);
            if (begin.Success)
            {
                if (PrivateKeyMaterial(lines, i, begin) is { } material)
                    found.Add(Make(path, i + 1, SecretDetectors.PrivateKeyId, SecretDetectors.PrivateKeyLabel, "critical", material, line, existing, previewable: false));
                continue;
            }
            foreach (var hit in SecretDetectors.Find(line))
                found.Add(Make(path, i + 1, hit.RuleId, hit.Label, hit.Severity, hit.Value, line, existing, previewable: true));
        }
        return found;
    }

    /// <summary>
    /// The header alone is not a key (documentation and code that looks for headers mention it). A key has material after it:
    /// on the same line up to the END marker, or in one of the next lines. Returns what identifies this key, or null.
    /// </summary>
    private static string? PrivateKeyMaterial(string[] lines, int index, System.Text.RegularExpressions.Match begin)
    {
        var rest = lines[index][(begin.Index + begin.Length)..];
        var end = SecretDetectors.EndRx.Match(rest);
        if (end.Success) return rest.Length >= 20 && end.Index >= 16 ? rest[..end.Index] : null;
        for (var j = index + 1; j < lines.Length && j <= index + 3; j++)
        {
            var l = lines[j].Trim();
            if (l.Length >= 16 && !l.Contains("-----", StringComparison.Ordinal) && SecretDetectors.KeyMaterialRx.IsMatch(l)) return l;
        }
        return null;
    }

    private Cand Make(string path, int line, string ruleId, string label, string severity, string value, string rawLine, bool existing, bool previewable)
    {
        // Never the value; at most its first 4 characters, and only when it is long enough that they give nothing away.
        var preview = previewable && value.Length >= 16 && value[..4].All(c => c != '`' && !char.IsControl(c)) ? $" It starts with `{value[..4]}`." : "";
        // A generic password in tests, examples or for a database on this machine does not fail a PR by default. Real key formats always do.
        if (SecretDetectors.IsGeneric(ruleId) && SecretDetectors.IsLocalOrTest(path, rawLine))
        {
            severity = "medium";
            preview += " It looks like a test, example or local value, so it is rated medium; if it works on a real system, treat it as high.";
        }
        var f = new ScannerFinding(
            ruleId, severity, "security", path, line, $"Hard-coded secret: {label}", Body(ruleId, label, preview, existing),
            "Rotate (revoke and replace) this secret now: removing the line is not enough, because it stays in the Git history. " +
            "Then load the new value from an environment variable, a key vault or the pipeline's secret store.",
            SecretRedactor.RedactLine(rawLine), "secret:" + key.Hmac(value), Anchored: !existing, Existing: existing);
        return new Cand(f, label, preview);
    }

    private static string Body(string ruleId, string label, string preview, bool existing)
    {
        var where = existing ? "A line that was already in the code before this pull request contains" : "This pull request adds a line that contains";
        return $"{where} {label} (rule {ruleId}).{preview} The value is not shown here. " +
            (existing ? "It does not count for the gate, because this pull request did not add it, but it should be rotated and removed. " : "") +
            "Anyone who can read this repository can use it, and it stays in the Git history even after the line is removed.";
    }
}
