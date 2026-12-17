namespace PrScan.Dependencies;

public enum PackageStatus
{
    /// <summary>Not in the base commit (new, or its version changed): counts toward the gate.</summary>
    Introduced,
    /// <summary>Already present in the base commit: report only.</summary>
    Existing,
}

/// <summary>
/// One advisory that affects a package version. Id, Cves and Summary are untrusted text from the vulnerability feed:
/// the publisher must neutralize Markdown, HTML and @mentions before posting them.
/// </summary>
public sealed record AdvisoryHit(string Id, IReadOnlyList<string> Cves, string Summary, SeverityLevel Severity, bool SeverityKnown, double? Score);

/// <summary>
/// One vulnerable package version (never one result per advisory). Name, Version and Files come from untrusted PR files:
/// the publisher must neutralize them before posting.
/// </summary>
public sealed record VulnerablePackage(
    string Ecosystem, string Name, string Version, PackageStatus Status, IReadOnlyList<AdvisoryHit> Advisories,
    SeverityLevel WorstSeverity, bool WorstSeverityAssumed, string? FixedVersion, IReadOnlyList<string> Files,
    DependencyKind Kind, IReadOnlyList<string> PreviousVersions);

public sealed record DependencyReport(
    IReadOnlyList<VulnerablePackage> Vulnerable,
    IReadOnlyList<NotCheckedItem> NotChecked,
    IReadOnlyList<EcosystemStatus> Databases,
    IReadOnlyList<string> MissingDatabases,
    IReadOnlyList<string> StaleDatabases,
    int PackagesChecked)
{
    public IEnumerable<VulnerablePackage> Introduced => Vulnerable.Where(v => v.Status == PackageStatus.Introduced);
    public IEnumerable<VulnerablePackage> Existing => Vulnerable.Where(v => v.Status == PackageStatus.Existing);
}

/// <summary>Compares the package sets of two commits and checks the packages against the local OSV copy. No network, no package manager.</summary>
public sealed class DependencyAnalyzer(IAdvisorySource source, int maxParallel = 8, bool checkExisting = true, int chunkSize = 200)
{
    private sealed record Group(string Ecosystem, string Name, string NameKey, string Version, List<PackageRef> Refs);

    public async Task<DependencyReport> AnalyzeAsync(PackageSet baseSet, PackageSet headSet, CancellationToken ct)
    {
        var baseKeys = new HashSet<(string, string, string)>();
        var baseVersions = new Dictionary<(string, string), List<string>>();
        foreach (var p in baseSet.Packages)
        {
            var nk = Ecosystems.NameKey(p.Ecosystem, p.Name);
            baseKeys.Add((p.Ecosystem, nk, p.Version));
            if (!baseVersions.TryGetValue((p.Ecosystem, nk), out var l)) baseVersions[(p.Ecosystem, nk)] = l = [];
            if (!l.Contains(p.Version)) l.Add(p.Version);
        }

        var groups = new Dictionary<(string, string, string), Group>();
        foreach (var p in headSet.Packages)
        {
            var nk = Ecosystems.NameKey(p.Ecosystem, p.Name);
            var key = (p.Ecosystem, nk, p.Version);
            if (!groups.TryGetValue(key, out var g)) groups[key] = g = new Group(p.Ecosystem, p.Name, nk, p.Version, []);
            g.Refs.Add(p);
        }

        var notChecked = new List<NotCheckedItem>(headSet.NotChecked);
        var found = new List<VulnerablePackage>();
        var used = new List<EcosystemStatus>();
        var missing = new List<string>();
        var stale = new List<string>();
        var checkedCount = 0;
        var sync = new object();

        var work = new List<(string Eco, List<Group> Chunk)>();
        foreach (var eco in groups.Values.Select(g => g.Ecosystem).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var all = groups.Values.Where(g => g.Ecosystem == eco).OrderBy(g => g.NameKey, StringComparer.Ordinal).ThenBy(g => g.Version, StringComparer.Ordinal).ToList();
            var st = source.GetStatus(eco);
            used.Add(st);
            if (!st.Present)
            {
                missing.Add(eco);
                notChecked.Add(new("(vulnerability database)", $"the {eco} vulnerability database is missing: {all.Count} package versions were not checked", eco));
                continue;
            }
            if (st.Stale) stale.Add(eco);
            var todo = checkExisting ? all : all.Where(g => !baseKeys.Contains((g.Ecosystem, g.NameKey, g.Version))).ToList();
            for (var i = 0; i < todo.Count; i += chunkSize) work.Add((eco, todo.GetRange(i, Math.Min(chunkSize, todo.Count - i))));
        }

        using var gate = new SemaphoreSlim(Math.Max(1, maxParallel));
        await Task.WhenAll(work.Select(async w =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var lookup = await source.FindAsync(w.Eco, w.Chunk.Select(g => g.Name).ToList(), ct);
                var localFound = new List<VulnerablePackage>();
                var localNc = new List<NotCheckedItem>();
                foreach (var g in w.Chunk)
                {
                    var status = baseKeys.Contains((g.Ecosystem, g.NameKey, g.Version)) ? PackageStatus.Existing : PackageStatus.Introduced;
                    if (!lookup.Available)
                    {
                        localNc.Add(new(FileOf(g), "the vulnerability database could not be read", g.Ecosystem, g.Name, g.Version));
                        continue;
                    }
                    if (!lookup.ByNameKey.TryGetValue(g.NameKey, out var advisories)) continue;
                    baseVersions.TryGetValue((g.Ecosystem, g.NameKey), out var prev);
                    Evaluate(g, status, advisories, prev, localFound, localNc);
                }
                lock (sync)
                {
                    found.AddRange(localFound);
                    notChecked.AddRange(localNc);
                    checkedCount += w.Chunk.Count;
                }
            }
            finally { gate.Release(); }
        }));

        var ordered = found
            .OrderBy(v => v.Status)
            .ThenByDescending(v => v.WorstSeverity)
            .ThenBy(v => v.Ecosystem, StringComparer.Ordinal)
            .ThenBy(v => v.Name, StringComparer.Ordinal)
            .ThenBy(v => v.Version, StringComparer.Ordinal)
            .ToList();
        var nc = notChecked.OrderBy(n => n.File, StringComparer.Ordinal).ThenBy(n => n.Package, StringComparer.Ordinal).ThenBy(n => n.Reason, StringComparer.Ordinal).ToList();
        return new DependencyReport(ordered, nc, used, missing, stale, checkedCount);
    }

    private static string FileOf(Group g) => g.Refs[0].File;

    private static void Evaluate(Group g, PackageStatus status, IReadOnlyList<AdvisoryRecord> advisories, List<string>? prev,
        List<VulnerablePackage> found, List<NotCheckedItem> notChecked)
    {
        var hits = new List<AdvisoryRecord>();
        string? unknownId = null;
        foreach (var a in advisories)
            switch (AdvisoryMatcher.Evaluate(a, g.Ecosystem, g.Name, g.Version))
            {
                case MatchResult.Affected: hits.Add(a); break;
                case MatchResult.Unknown: unknownId ??= a.Id; break;
            }

        if (hits.Count == 0)
        {
            if (unknownId is not null)
                notChecked.Add(new(FileOf(g), $"advisory {unknownId} could not be evaluated: the version or its affected range is not comparable", g.Ecosystem, g.Name, g.Version));
            return;
        }

        var ordered = hits.OrderByDescending(h => h.Severity).ThenBy(h => h.Id, StringComparer.Ordinal).ToList();
        var worst = ordered[0].Severity;
        var assumed = !ordered.Any(h => h.SeverityKnown && h.Severity == worst);
        var fix = AdvisoryMatcher.LowestCommonFix(ordered, g.Ecosystem, g.Name, g.Version);
        if (fix is not null && g.Ecosystem == Ecosystems.Go && !fix.StartsWith('v')) fix = "v" + fix;

        var kinds = g.Refs.Select(r => r.Kind).ToHashSet();
        var kind = kinds.Contains(DependencyKind.Direct) ? DependencyKind.Direct
            : kinds.Contains(DependencyKind.Transitive) ? DependencyKind.Transitive
            : kinds.All(k => k == DependencyKind.Dev) ? DependencyKind.Dev : DependencyKind.Unknown;

        found.Add(new VulnerablePackage(
            g.Ecosystem, g.Name, g.Version, status,
            ordered.Select(h => new AdvisoryHit(h.Id, h.Cves.ToList(), h.Summary, h.Severity, h.SeverityKnown, h.Score)).ToList(),
            worst, assumed, fix,
            g.Refs.Select(r => r.File).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            kind,
            status == PackageStatus.Introduced && prev is not null ? prev.Where(v => v != g.Version).ToList() : []));
    }
}

/// <summary>Reads both commits, builds both package sets and analyzes the difference.</summary>
public sealed class DependencyScanService(PackageSetBuilder builder, DependencyAnalyzer analyzer)
{
    public async Task<DependencyReport> ScanAsync(IBlobSource baseCommit, IBlobSource headCommit, CancellationToken ct)
    {
        // One after the other: a commit can hold several large lock files, and their blobs are buffered in memory while they are parsed.
        var baseSet = await builder.BuildAsync(baseCommit, ct);
        var headSet = await builder.BuildAsync(headCommit, ct);
        // If the base commit could not be listed, nothing may be called "new": every package would look introduced.
        if (baseSet.ListingFailed)
        {
            var report = await analyzer.AnalyzeAsync(headSet, headSet, ct);
            return report with { NotChecked = [.. report.NotChecked, new NotCheckedItem("(repository)", "the base commit could not be read, so no package is treated as newly introduced")] };
        }
        return await analyzer.AnalyzeAsync(baseSet, headSet, ct);
    }
}
