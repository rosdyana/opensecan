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
/// <remarks>
/// Records that share an id or alias (GHSA, CVE, PYSEC...) are one hit: <see cref="Id"/> is the primary record (worst severity),
/// <see cref="AllIds"/> lists every merged id, <see cref="Cves"/> every CVE alias. <see cref="IsIntroduced"/> is true when no base
/// version of the package was affected by this advisory.
/// </remarks>
public sealed record AdvisoryHit(
    string Id, IReadOnlyList<string> Cves, string Summary, SeverityLevel Severity, bool SeverityKnown, double? Score,
    IReadOnlyList<string> AllIds, bool IsMalicious, bool IsIntroduced);

/// <summary>Where a package is declared: a file and a 1-based line (0 when the parser has no line). Untrusted, like the package name.</summary>
public sealed record PackageLocation(string File, int Line);

/// <summary>
/// One vulnerable package version (never one result per advisory). Name, Version and Files come from untrusted PR files:
/// the publisher must neutralize them before posting.
/// <para><see cref="Status"/> is Introduced when at least one advisory is new in this PR. <see cref="WorstSeverity"/> is the gate severity:
/// the worst of the introduced advisories when the package is Introduced, otherwise the worst of all. <see cref="WorstSeverityOverall"/> covers all.
/// For a malicious package (<see cref="IsMalicious"/>) <see cref="FixedVersion"/> is always null: remove the package and treat the machine and its secrets as compromised.</para>
/// </summary>
public sealed record VulnerablePackage(
    string Ecosystem, string Name, string Version, PackageStatus Status, IReadOnlyList<AdvisoryHit> Advisories,
    SeverityLevel WorstSeverity, bool WorstSeverityAssumed, string? FixedVersion, IReadOnlyList<string> Files,
    DependencyKind Kind, IReadOnlyList<string> PreviousVersions, bool IsMalicious = false, SeverityLevel WorstSeverityOverall = SeverityLevel.Low,
    IReadOnlyList<PackageLocation>? Locations = null)
{
    /// <summary>Every declaration of this version with its line, in file and line order. The lines are what a comment is anchored to.</summary>
    public IReadOnlyList<PackageLocation> Declarations => Locations ?? [.. Files.Select(f => new PackageLocation(f, 0))];

    public IReadOnlyList<AdvisoryHit> IntroducedAdvisories => Advisories.Where(a => a.IsIntroduced).ToList();
    public IReadOnlyList<AdvisoryHit> ExistingAdvisories => Advisories.Where(a => !a.IsIntroduced).ToList();
}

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
                    if (!lookup.Available)
                    {
                        localNc.Add(new(FileOf(g), "the vulnerability database could not be read", g.Ecosystem, g.Name, g.Version));
                        continue;
                    }
                    if (!lookup.ByNameKey.TryGetValue(g.NameKey, out var advisories)) continue;
                    baseVersions.TryGetValue((g.Ecosystem, g.NameKey), out var prev);
                    Evaluate(g, advisories, prev, localFound, localNc);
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

        var baseNc = baseSet.NotChecked.Select(NcKey).ToHashSet();
        for (var i = 0; i < notChecked.Count; i++)
        {
            var n = notChecked[i];
            var sameInBase = baseNc.Contains(NcKey(n)) ||
                (n.Ecosystem is not null && n.Package is not null && n.Version is not null && baseKeys.Contains((n.Ecosystem, Ecosystems.NameKey(n.Ecosystem, n.Package), n.Version)));
            if (sameInBase) notChecked[i] = n with { InBase = true };
        }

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

    /// <summary>Same file, package and reason, with numbers (line numbers, counts) ignored so a shifted line does not make an old item look new.</summary>
    private static (string, string, string) NcKey(NotCheckedItem n) =>
        (n.File, n.Package ?? "", System.Text.RegularExpressions.Regex.Replace(n.Reason, "[0-9]+", "#", System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)));

    private static string FileOf(Group g) => g.Refs[0].File;

    private static void Evaluate(Group g, IReadOnlyList<AdvisoryRecord> advisories, List<string>? prev,
        List<VulnerablePackage> found, List<NotCheckedItem> notChecked)
    {
        var hits = new List<AdvisoryRecord>();
        string? unknownId = null;
        foreach (var a in advisories)
            switch (AdvisoryMatcher.Evaluate(a, g.Ecosystem, g.Name, g.Version))
            {
                case MatchResult.Affected: hits.Add(a.WithMaliciousSeverity()); break;
                case MatchResult.Unknown: unknownId ??= a.Id; break;
            }

        if (hits.Count == 0)
        {
            if (unknownId is not null)
                notChecked.Add(new(FileOf(g), $"advisory {unknownId} could not be evaluated: the version or its affected range is not comparable", g.Ecosystem, g.Name, g.Version));
            return;
        }

        // Identities (ids and aliases) of every advisory that already affected some base version of this package.
        var baseIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var bv in prev ?? [])
            foreach (var a in advisories)
                if (AdvisoryMatcher.Evaluate(a, g.Ecosystem, g.Name, bv) == MatchResult.Affected) AddIdentities(baseIds, a);

        var clusters = Cluster(hits);
        var hitList = new List<AdvisoryHit>();
        foreach (var c in clusters)
        {
            var primary = c.OrderByDescending(r => r.Severity).ThenByDescending(r => r.SeverityKnown).ThenBy(r => r.Id, StringComparer.Ordinal).First();
            var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in c) AddIdentities(identities, r);
            var cves = c.SelectMany(r => r.Cves).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.Ordinal).ToList();
            var ids = c.Select(r => r.Id).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            hitList.Add(new AdvisoryHit(primary.Id, cves, primary.Summary, primary.Severity, primary.SeverityKnown, c.Max(r => r.Score), ids,
                c.Any(r => r.IsMalicious), IsIntroduced: !identities.Overlaps(baseIds)));
        }

        var ordered = hitList.OrderByDescending(h => h.Severity).ThenBy(h => h.Id, StringComparer.Ordinal).ToList();
        var introduced = ordered.Where(h => h.IsIntroduced).ToList();
        var gateSet = introduced.Count > 0 ? introduced : ordered;
        var worst = gateSet[0].Severity;
        var assumed = !gateSet.Any(h => h.SeverityKnown && h.Severity == worst);
        var malicious = ordered.Any(h => h.IsMalicious);
        // A malicious package has no version to upgrade to: the advice is removal, so no fixed version is offered.
        var fix = malicious ? null : AdvisoryMatcher.LowestCommonFix(hits, g.Ecosystem, g.Name, g.Version);
        if (fix is not null && g.Ecosystem == Ecosystems.Go && !fix.StartsWith('v')) fix = "v" + fix;

        var kinds = g.Refs.Select(r => r.Kind).ToHashSet();
        var kind = kinds.Contains(DependencyKind.Direct) ? DependencyKind.Direct
            : kinds.Contains(DependencyKind.Transitive) ? DependencyKind.Transitive
            : kinds.All(k => k == DependencyKind.Dev) ? DependencyKind.Dev : DependencyKind.Unknown;

        var status = introduced.Count > 0 ? PackageStatus.Introduced : PackageStatus.Existing;
        found.Add(new VulnerablePackage(
            g.Ecosystem, g.Name, g.Version, status, ordered,
            worst, assumed, fix,
            g.Refs.Select(r => r.File).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList(),
            kind,
            status == PackageStatus.Introduced && prev is not null ? prev.Where(v => v != g.Version).ToList() : [],
            malicious, ordered[0].Severity,
            g.Refs.Select(r => new PackageLocation(r.File, r.Line)).Distinct().OrderBy(l => l.File, StringComparer.Ordinal).ThenBy(l => l.Line).ToList()));
    }

    private static void AddIdentities(HashSet<string> set, AdvisoryRecord r)
    {
        set.Add(r.Id);
        foreach (var a in r.Aliases) set.Add(a);
    }

    /// <summary>Groups records that share an id or an alias.</summary>
    private static List<List<AdvisoryRecord>> Cluster(List<AdvisoryRecord> records)
    {
        var clusters = new List<(List<AdvisoryRecord> Recs, HashSet<string> Ids)>();
        foreach (var r in records)
        {
            var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            AddIdentities(ids, r);
            var overlapping = clusters.Where(c => c.Ids.Overlaps(ids)).ToList();
            var merged = (Recs: new List<AdvisoryRecord> { r }, Ids: ids);
            foreach (var c in overlapping)
            {
                merged.Recs.AddRange(c.Recs);
                merged.Ids.UnionWith(c.Ids);
                clusters.Remove(c);
            }
            clusters.Add(merged);
        }
        return clusters.Select(c => c.Recs).ToList();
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
