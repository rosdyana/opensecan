using System.Text;
using Microsoft.Extensions.Options;
using PrScan.Dependencies;
using PrScan.Options;
using PrScan.Git;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>
/// Vulnerable libraries (F61, F62, F81): compares the package lists of the merge base and the source commit and checks them against the
/// local OSV copy. Nothing is run and nothing leaves the machine. A package version that brings a new advisory is a finding that can fail
/// the PR; one that was already there is report-only. A missing vulnerability database does not fail the scan, but is said loudly and
/// keeps the open findings of that ecosystem open.
/// </summary>
public sealed class DependencyScanner(DependencyScanService service, IOptions<PrScanOptions> options) : IScanner
{
    public const string ScannerId = "dependencies";
    public const string VulnerableRule = "vulnerable-dependency", MaliciousRule = "malicious-package";
    public const int MaxExisting = 50, MaxNotChecked = 50, MaxAdvisoriesShown = 10;
    private const string Pseudo = "(dependencies)";

    public string Id => ScannerId;
    public string Label => "dependencies";

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        var empty = new ScannerResult([], new HashSet<string>(), []);
        if (input.Source is not { } src) return empty;
        // Without a manifest or lock file in the change, no package list changed: nothing is parsed and the database is not touched.
        if (!input.AllChanged.Any(c => ManifestCatalog.Classify(c.Path) != ManifestKind.None)) return empty;

        var report = await service.ScanAsync(new GitBlobSource(src.Git, src.RepoId, src.BaseSha), new GitBlobSource(src.Git, src.RepoId, src.SourceSha), ct);

        var changed = input.AllChanged.Where(c => c.Status != 'D').ToDictionary(c => c.Path, StringComparer.Ordinal);
        Dictionary<string, List<(int Start, int Count)>?> ranges = new(StringComparer.Ordinal);
        List<ScannerFinding> findings = [];

        foreach (var p in report.Introduced)
            findings.Add(await MakeAsync(p, input, changed, ranges, ct));
        var existing = report.Existing.ToList();
        foreach (var p in existing.Take(MaxExisting))
            findings.Add(await MakeAsync(p, input, changed, ranges, ct));

        List<Skipped> skipped = [];
        if (existing.Count > MaxExisting)
            skipped.Add(new Skipped(Pseudo, $"not listed: {existing.Count - MaxExisting} more vulnerable packages that were already there (report only; the worst {MaxExisting} are listed)"));
        var unscanned = AddNotChecked(report, skipped);
        var (warnings, keepOpen) = Warnings(report);
        return new ScannerResult(findings, unscanned, skipped) { Warnings = warnings, KeepOpen = keepOpen };
    }

    private static async Task<ScannerFinding> MakeAsync(VulnerablePackage p, ScanInput input, Dictionary<string, ChangedFile> changed,
        Dictionary<string, List<(int Start, int Count)>?> ranges, CancellationToken ct)
    {
        var introduced = p.Status == PackageStatus.Introduced;
        var decls = p.Declarations;
        // The file that holds the package and that this PR changed; a lock file that was not touched is only named when there is nothing better.
        var where = decls.Where(d => changed.ContainsKey(d.File)).OrderBy(d => d.File, StringComparer.Ordinal).ThenBy(d => d.Line).FirstOrDefault() ?? decls[0];
        var line = decls.Where(d => d.File == where.File && d.Line > 0).Select(d => d.Line).DefaultIfEmpty(0).Min();

        var anchored = false;
        if (introduced && line > 0 && changed.TryGetValue(where.File, out var cf))
        {
            if (!ranges.TryGetValue(where.File, out var r)) ranges[where.File] = r = await input.Loader.AddedRangesAsync(cf, ct);
            anchored = r is not null && r.Any(x => line >= x.Start && line - x.Start < x.Count);
        }

        var name = Clean(p.Name, 80);
        var version = Clean(p.Version, 60);
        var severity = p.WorstSeverity.ToString().ToLowerInvariant();
        var n = p.Advisories.Count;
        string title;
        if (p.IsMalicious) title = $"{name} {version} is a known malicious package";
        else
        {
            var fix = p.FixedVersion is null ? "no fixed version known" : "fix: " + Clean(p.FixedVersion, 60);
            title = $"{name} {version} has {n} known {(n == 1 ? "vulnerability" : "vulnerabilities")} ({fix})";
        }

        var ids = p.IntroducedAdvisories.Select(a => a.Id).Order(StringComparer.Ordinal);
        var basis = $"{p.Ecosystem}|{Ecosystems.NameKey(p.Ecosystem, p.Name)}|{p.Version}|{(introduced ? string.Join(",", ids) : "")}";
        return new ScannerFinding(p.IsMalicious ? MaliciousRule : VulnerableRule, p.IsMalicious ? "critical" : severity, "security", where.File, Math.Max(1, line),
            title, Body(p), Suggestion(p), $"{name} {version}", basis, anchored, Existing: !introduced);
    }

    private static string Body(VulnerablePackage p)
    {
        var sb = new StringBuilder();
        var kind = p.Kind switch { DependencyKind.Direct => "direct dependency", DependencyKind.Transitive => "transitive dependency (pulled in by another package)", DependencyKind.Dev => "development dependency", _ => "dependency" };
        sb.Append($"{p.Ecosystem} package {Clean(p.Name, 80)} {Clean(p.Version, 60)}, a {kind}.\n");
        if (p.IsMalicious) sb.Append("The advisory feed lists this package as malicious.\n");
        var files = p.Files.Select(f => Clean(f, 120)).ToList();
        sb.Append("Found in: ").Append(string.Join(", ", files.Take(5))).Append(files.Count > 5 ? $" and {files.Count - 5} more" : "").Append('.').Append('\n');
        if (p.PreviousVersions.Count > 0) sb.Append("Earlier versions in the base commit: ").Append(string.Join(", ", p.PreviousVersions.Take(5).Select(v => Clean(v, 60)))).Append(".\n");
        if (p.WorstSeverityAssumed) sb.Append("Severity unknown, assumed medium.\n");

        var intro = p.IntroducedAdvisories;
        var before = p.ExistingAdvisories;
        var shown = 0;
        void List(string heading, IReadOnlyList<AdvisoryHit> hits)
        {
            if (hits.Count == 0 || shown >= MaxAdvisoriesShown) return;
            sb.Append('\n').Append(heading).Append('\n');
            foreach (var h in hits)
            {
                if (shown >= MaxAdvisoriesShown) break;
                shown++;
                var cves = h.Cves.Count > 0 ? " (" + string.Join(", ", h.Cves.Take(5).Select(c => Clean(c, 40))) + ")" : "";
                var sev = h.SeverityKnown ? h.Severity.ToString().ToLowerInvariant() : "severity unknown, assumed medium";
                sb.Append($"- {Clean(h.Id, 60)}{cves}, {sev}: {Clean(h.Summary, 200)}\n");
            }
        }
        List("New advisories (not present before this pull request):", intro);
        List("Advisories that were already there:", before);
        var more = p.Advisories.Count - shown;
        if (more > 0) sb.Append($"and {more} more.\n");
        return sb.ToString().TrimEnd();
    }

    private static string Suggestion(VulnerablePackage p)
    {
        if (p.IsMalicious)
            return "Remove this package now and check whether it was installed anywhere. Treat the machine that installed it, and every secret on it (tokens, keys, passwords, environment variables), as compromised: rotate them.";
        if (p.FixedVersion is null)
            return "No fixed version is known. Check the advisories for a workaround, move to another package, or accept the risk and waive this finding with a reason.";
        var fix = Clean(p.FixedVersion, 60);
        return p.Kind == DependencyKind.Transitive
            ? $"This package is pulled in by another one. Upgrade the package that depends on it to a version that uses {Clean(p.Name, 80)} {fix} or later, or add an override (for example overrides, resolutions or a constraint file) that forces {fix} or later."
            : $"Upgrade {Clean(p.Name, 80)} to {fix} or later.";
    }

    /// <summary>New "not checked" items go to the skipped list (at most 50, then a count); items that were already the case in the base are one line.</summary>
    private static HashSet<string> AddNotChecked(DependencyReport report, List<Skipped> skipped)
    {
        HashSet<string> unscanned = new(StringComparer.Ordinal);
        var items = report.NotChecked.Where(i => i.File != "(vulnerability database)").ToList(); // said as a warning instead
        foreach (var i in items.Where(i => i.Package is null && !i.File.StartsWith('(')))
            unscanned.Add(i.File); // the whole file could not be read: what it held is unknown, so its open findings stay open
        var fresh = items.Where(i => !i.InBase).ToList();
        foreach (var i in fresh.Take(MaxNotChecked))
        {
            var what = i.Package is null ? "" : $" {Clean(i.Package, 80)}{(i.Version is null ? "" : " " + Clean(i.Version, 60))}:";
            skipped.Add(new Skipped(Clean(i.File, 200), $"not checked by the dependency scanner:{what} {Clean(i.Reason, 300)}"));
        }
        if (fresh.Count > MaxNotChecked)
            skipped.Add(new Skipped(Pseudo, $"not checked by the dependency scanner: {fresh.Count - MaxNotChecked} more items (details cut)"));
        var old = items.Count(i => i.InBase);
        if (old > 0)
            skipped.Add(new Skipped(Pseudo, $"not checked by the dependency scanner: {old} items that were already not checked before this pull request"));
        return unscanned;
    }

    private (List<string> Warnings, Func<string, bool>? KeepOpen) Warnings(DependencyReport report)
    {
        List<string> warnings = [];
        var o = options.Value.Osv;
        var off = !o.Enabled && string.IsNullOrEmpty(o.LocalFolder);
        foreach (var eco in report.MissingDatabases)
            warnings.Add($"Dependencies were NOT checked: the {eco} vulnerability database is missing" +
                (off ? " (the vulnerability database is switched off: PrScan:Osv:Enabled is false and no LocalFolder is set)." : ". It is imported or downloaded by the daily update."));
        foreach (var s in report.Databases.Where(s => s.Present && s.Stale))
            warnings.Add($"The {s.Ecosystem} vulnerability database is {(int)(s.Age?.TotalDays ?? 0)} days old (limit {o.StaleAfterDays} days): newly published advisories may be missing.");
        var listingFailed = report.NotChecked.Any(i => i.File == "(repository)");
        if (listingFailed)
            warnings.Add("Dependencies were NOT fully checked: a commit could not be read completely, so packages may be missing or may look new.");

        var missing = report.MissingDatabases.ToHashSet(StringComparer.Ordinal);
        if (missing.Count == 0 && !listingFailed) return (warnings, null);
        return (warnings, file => listingFailed || (ManifestCatalog.EcosystemOf(ManifestCatalog.Classify(file)) is { } e && missing.Contains(e)));
    }

    /// <summary>Untrusted text on one line, without control characters, backticks or more than <paramref name="max"/> characters.</summary>
    internal static string Clean(string? s, int max)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(Math.Min(s.Length, max + 3));
        var space = false;
        foreach (var ch in s)
        {
            if (char.IsControl(ch) || char.IsWhiteSpace(ch)) { space = sb.Length > 0; continue; }
            if (space) { sb.Append(' '); space = false; }
            sb.Append(ch == '`' ? '\'' : ch);
            if (sb.Length >= max) { sb.Append("..."); break; }
        }
        return sb.ToString();
    }
}
