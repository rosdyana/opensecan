using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using PrScan.Dependencies;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Tests;

internal sealed class FakeAdvisories : IAdvisorySource
{
    private readonly Dictionary<string, Dictionary<string, List<AdvisoryRecord>>> _data = [];
    public Dictionary<string, EcosystemStatus> Statuses { get; } = [];
    public int Delay { get; set; }
    private int _now, _max;
    public int MaxConcurrent => _max;

    public FakeAdvisories Add(string eco, string name, AdvisoryRecord a, bool stale = false)
    {
        if (!_data.TryGetValue(eco, out var d)) _data[eco] = d = [];
        var key = Ecosystems.NameKey(eco, name);
        if (!d.TryGetValue(key, out var l)) d[key] = l = [];
        l.Add(a);
        Statuses[eco] = Status(eco, true, stale);
        return this;
    }

    public FakeAdvisories Present(string eco, bool stale = false) { Statuses[eco] = Status(eco, true, stale); _data.TryAdd(eco, []); return this; }

    private static EcosystemStatus Status(string eco, bool present, bool stale) =>
        new(eco, present, present ? DateTimeOffset.UtcNow : null, present ? TimeSpan.FromDays(stale ? 9 : 1) : null, stale, 1, "test", null, null);

    public EcosystemStatus GetStatus(string ecosystem) => Statuses.TryGetValue(ecosystem, out var s) ? s : Status(ecosystem, false, false);

    public async Task<AdvisoryLookup> FindAsync(string ecosystem, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        var n = Interlocked.Increment(ref _now);
        int m;
        while ((m = _max) < n && Interlocked.CompareExchange(ref _max, n, m) != m) { }
        try
        {
            if (Delay > 0) await Task.Delay(Delay, ct);
            var res = new Dictionary<string, IReadOnlyList<AdvisoryRecord>>();
            if (_data.TryGetValue(ecosystem, out var d))
                foreach (var name in names)
                    if (d.TryGetValue(Ecosystems.NameKey(ecosystem, name), out var l)) res[Ecosystems.NameKey(ecosystem, name)] = l;
            return new AdvisoryLookup(_data.ContainsKey(ecosystem), res);
        }
        finally { Interlocked.Decrement(ref _now); }
    }

    public static AdvisoryRecord Adv(string id, string eco, string name, string fixedIn, SeverityLevel sev = SeverityLevel.High, bool known = true, string[]? aliases = null, string introduced = "0", string type = "ECOSYSTEM") =>
        new(id, aliases ?? [], "summary " + id, sev, known, null,
            [new AffectedEntry(eco, name, [new AffectedRange(type, [new RangeEvent("introduced", introduced), new RangeEvent("fixed", fixedIn)])], [])]);
}

public class DependencyAnalyzerTests
{
    private static PackageSet Set(params PackageRef[] p) => new(p, []);
    private static PackageRef Npm(string n, string v, string file = "package-lock.json", DependencyKind k = DependencyKind.Unknown) => new(Ecosystems.Npm, n, v, file, 1, k);

    [Fact]
    public async Task Introduced_changed_and_existing_packages_are_told_apart()
    {
        var db = new FakeAdvisories()
            .Add("npm", "lodash", FakeAdvisories.Adv("GHSA-l", "npm", "lodash", "4.17.21", aliases: ["CVE-2021-0001"], type: "SEMVER"))
            .Add("npm", "minimist", FakeAdvisories.Adv("GHSA-m", "npm", "minimist", "1.2.6", type: "SEMVER"))
            .Add("npm", "axios", FakeAdvisories.Adv("GHSA-a", "npm", "axios", "0.21.2", introduced: "0.21.0", type: "SEMVER"))
            .Add("npm", "express", FakeAdvisories.Adv("GHSA-e", "npm", "express", "4.17.3", type: "SEMVER"));
        var baseSet = Set(Npm("lodash", "4.17.20"), Npm("minimist", "1.2.5"), Npm("axios", "0.20.0"));
        var head = Set(Npm("lodash", "4.17.20"), Npm("minimist", "1.2.5"), Npm("axios", "0.21.0"), Npm("express", "4.17.0"), Npm("safe", "1.0.0"));

        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(baseSet, head, CancellationToken.None);

        Assert.Equal(["axios", "express"], rep.Introduced.Select(v => v.Name).Order());
        Assert.Equal(["lodash", "minimist"], rep.Existing.Select(v => v.Name).Order());
        var axios = rep.Introduced.Single(v => v.Name == "axios");
        Assert.Equal(["0.20.0"], axios.PreviousVersions); // changed to a vulnerable version
        Assert.Empty(rep.Introduced.Single(v => v.Name == "express").PreviousVersions);
        Assert.Equal("4.17.21", rep.Existing.Single(v => v.Name == "lodash").FixedVersion);
        Assert.Equal(["CVE-2021-0001"], rep.Existing.Single(v => v.Name == "lodash").Advisories[0].Cves);
        Assert.Equal(5, rep.PackagesChecked);
        Assert.Empty(rep.MissingDatabases);
        Assert.Empty(rep.StaleDatabases);
    }

    [Fact]
    public async Task One_result_per_package_version_with_all_advisories_worst_severity_and_lowest_common_fix()
    {
        var db = new FakeAdvisories()
            .Add("npm", "express", FakeAdvisories.Adv("A", "npm", "express", "4.17.3", SeverityLevel.Medium, aliases: ["CVE-1"], type: "SEMVER"))
            .Add("npm", "express", FakeAdvisories.Adv("B", "npm", "express", "4.18.0", SeverityLevel.Critical, aliases: ["CVE-2", "GHSA-x"], type: "SEMVER"))
            .Add("npm", "express", FakeAdvisories.Adv("C", "npm", "express", "9.0.0", SeverityLevel.Low, introduced: "5.0.0", type: "SEMVER"));
        var head = Set(
            Npm("express", "4.17.0", "package-lock.json", DependencyKind.Transitive),
            Npm("express", "4.17.0", "web/yarn.lock", DependencyKind.Direct));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, head, CancellationToken.None);

        var v = Assert.Single(rep.Vulnerable);
        Assert.Equal(["B", "A"], v.Advisories.Select(a => a.Id)); // C does not affect 4.17.0
        Assert.Equal(["CVE-2"], v.Advisories[0].Cves);
        Assert.Equal(SeverityLevel.Critical, v.WorstSeverity);
        Assert.False(v.WorstSeverityAssumed);
        Assert.Equal("4.18.0", v.FixedVersion);
        Assert.Equal(["package-lock.json", "web/yarn.lock"], v.Files);
        Assert.Equal(DependencyKind.Direct, v.Kind);
    }

    [Fact]
    public async Task Unknown_severity_is_medium_and_marked_assumed_and_missing_fix_is_null()
    {
        var db = new FakeAdvisories().Add("npm", "x", FakeAdvisories.Adv("A", "npm", "x", "2.0.0", SeverityLevel.Medium, known: false, type: "SEMVER") with
        { Affected = [new AffectedEntry("npm", "x", [new AffectedRange("SEMVER", [new RangeEvent("introduced", "0"), new RangeEvent("last_affected", "9.9.9")])], [])] });
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, Set(Npm("x", "1.0.0")), CancellationToken.None);
        var v = Assert.Single(rep.Vulnerable);
        Assert.Equal(SeverityLevel.Medium, v.WorstSeverity);
        Assert.True(v.WorstSeverityAssumed);
        Assert.Null(v.FixedVersion);
    }

    [Fact]
    public async Task Uncomparable_versions_and_advisories_are_not_checked_never_safe()
    {
        var db = new FakeAdvisories()
            .Add("npm", "weird", FakeAdvisories.Adv("W", "npm", "weird", "2.0.0", type: "SEMVER"))
            .Add("Go", "example.com/m", FakeAdvisories.Adv("G", "Go", "example.com/m", "abc", type: "GIT") with
            { Affected = [new AffectedEntry("Go", "example.com/m", [new AffectedRange("GIT", [new RangeEvent("introduced", "0"), new RangeEvent("fixed", "abc")])], [])] });
        var head = Set(Npm("weird", "git+https://example.com/weird.git#main"), Npm("nobody-knows", "not-a-version"),
            new PackageRef("Go", "example.com/m", "v1.0.0", "go.mod", 1));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, head, CancellationToken.None);

        Assert.Empty(rep.Vulnerable);
        Assert.Equal(2, rep.NotChecked.Count); // "nobody-knows" has no advisories at all, so nothing to evaluate
        Assert.Contains(rep.NotChecked, n => n.Package == "weird" && n.Reason.Contains("advisory W ", StringComparison.Ordinal));
        Assert.Contains(rep.NotChecked, n => n.Package == "example.com/m" && n.Reason.Contains("advisory G ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Missing_and_stale_databases_are_reported_and_parser_findings_pass_through()
    {
        var db = new FakeAdvisories().Present("npm", stale: true);
        var head = new PackageSet([Npm("a", "1.0.0"), new PackageRef(Ecosystems.PyPI, "django", "3.2", "requirements.txt", 1)],
            [new NotCheckedItem("yarn.lock", "unexpected format: unexpected line 3", Ecosystems.Npm)]);
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, head, CancellationToken.None);

        Assert.Equal(["PyPI"], rep.MissingDatabases);
        Assert.Equal(["npm"], rep.StaleDatabases);
        Assert.Contains(rep.NotChecked, n => n.File == "yarn.lock");
        Assert.Contains(rep.NotChecked, n => n.Reason.Contains("PyPI vulnerability database is missing", StringComparison.Ordinal) && n.Reason.Contains('1'));
        Assert.Equal(2, rep.Databases.Count);
    }

    [Fact]
    public async Task Names_are_matched_with_ecosystem_normalization()
    {
        var db = new FakeAdvisories().Add("PyPI", "Django", FakeAdvisories.Adv("D", "PyPI", "Django", "3.2.1"))
            .Add("NuGet", "Newtonsoft.Json", FakeAdvisories.Adv("N", "NuGet", "Newtonsoft.Json", "13.0.1"));
        var head = Set(new PackageRef("PyPI", "django", "3.2", "requirements.txt", 1), new PackageRef("PyPI", "DJANGO", "3.2", "dev-requirements.txt", 2),
            new PackageRef("NuGet", "newtonsoft.json", "12.0.3", "a.csproj", 1));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, head, CancellationToken.None);
        Assert.Equal(2, rep.Vulnerable.Count);
        Assert.Equal(["dev-requirements.txt", "requirements.txt"], rep.Vulnerable.Single(v => v.Ecosystem == "PyPI").Files);
    }

    [Fact]
    public async Task Go_fix_versions_keep_their_v_prefix()
    {
        var db = new FakeAdvisories().Add("Go", "golang.org/x/text", FakeAdvisories.Adv("G", "Go", "golang.org/x/text", "0.3.8", type: "SEMVER"));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, Set(new PackageRef("Go", "golang.org/x/text", "v0.3.7", "go.mod", 1)), CancellationToken.None);
        Assert.Equal("v0.3.8", Assert.Single(rep.Vulnerable).FixedVersion);
    }

    [Fact]
    public async Task Existing_packages_can_be_left_out_of_the_check()
    {
        var db = new FakeAdvisories().Add("npm", "x", FakeAdvisories.Adv("A", "npm", "x", "2.0.0", type: "SEMVER"));
        var same = Set(Npm("x", "1.0.0"));
        Assert.Empty((await new DependencyAnalyzer(db, checkExisting: false).AnalyzeAsync(same, same, CancellationToken.None)).Vulnerable);
        Assert.Single((await new DependencyAnalyzer(db).AnalyzeAsync(same, same, CancellationToken.None)).Existing);
    }

    [Fact]
    public async Task Checks_run_in_parallel_up_to_the_limit()
    {
        var db = new FakeAdvisories { Delay = 30 }.Present("npm");
        var head = Set(Enumerable.Range(0, 400).Select(i => Npm("pkg" + i, "1.0.0")).ToArray());
        var rep = await new DependencyAnalyzer(db, maxParallel: 3, chunkSize: 10).AnalyzeAsync(PackageSet.Empty, head, CancellationToken.None);
        Assert.Equal(400, rep.PackagesChecked);
        Assert.InRange(db.MaxConcurrent, 2, 3);
    }

    [Fact]
    public async Task Output_does_not_depend_on_input_order_or_timing()
    {
        var db = new FakeAdvisories { Delay = 1 };
        foreach (var n in new[] { "a", "b", "c", "d" }) db.Add("npm", n, FakeAdvisories.Adv("ADV-" + n, "npm", n, "2.0.0", type: "SEMVER"));
        var pk = new[] { "d", "b", "a", "c" }.Select(n => Npm(n, "1.0.0")).ToArray();
        var r1 = await new DependencyAnalyzer(db, 4, chunkSize: 1).AnalyzeAsync(PackageSet.Empty, Set(pk), CancellationToken.None);
        var r2 = await new DependencyAnalyzer(db, 1, chunkSize: 4).AnalyzeAsync(PackageSet.Empty, Set(pk.Reverse().ToArray()), CancellationToken.None);
        Assert.Equal(r1.Vulnerable.Select(v => v.Name), r2.Vulnerable.Select(v => v.Name));
        Assert.Equal(["a", "b", "c", "d"], r1.Vulnerable.Select(v => v.Name));
    }

    // ---- git + real database end to end ----
    private sealed class RepoEnv : IDisposable
    {
        public string Dir = OsvFixtures.Temp();
        public GitFixture Origin = null!;
        public GitService Git = null!;
        public void Dispose() { try { Directory.Delete(Dir, true); } catch (IOException) { } }

        public static RepoEnv Create()
        {
            var e = new RepoEnv();
            e.Origin = new GitFixture(e.Dir);
            return e;
        }

        public void CloneBare(string id)
        {
            var data = Path.Combine(Dir, "data");
            Directory.CreateDirectory(Path.Combine(data, "repos"));
            Origin.Run("clone", "--bare", "-q", Origin.Work, Path.Combine(data, "repos", id + ".git"));
            var o = new PrScanOptions { DataDirectory = data, Ado = { CollectionUrl = "https://ado.example.com/c", Pat = "pat" } };
            Git = new GitService(new ProcessGitRunner(), new LocalResolver(() => ""), Microsoft.Extensions.Options.Options.Create(o), NullLogger<GitService>.Instance);
        }
    }

    [Fact]
    public async Task End_to_end_from_two_git_commits_with_a_real_osv_database()
    {
        using var env = RepoEnv.Create();
        var baseSha = env.Origin.Commit("base",
            ("package-lock.json", "{\"lockfileVersion\":3,\"packages\":{\"\":{\"dependencies\":{\"lodash\":\"4\"}},\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}"),
            ("go.mod", "module m\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.7\n"));
        env.Origin.Run("checkout", "-q", "-b", "feature");
        var headSha = env.Origin.Commit("head",
            ("package-lock.json", "{\"lockfileVersion\":3,\"packages\":{\"\":{\"dependencies\":{\"lodash\":\"4\",\"minimist\":\"1\"}},\"node_modules/lodash\":{\"version\":\"4.17.20\"},\"node_modules/minimist\":{\"version\":\"1.2.5\"}}}"),
            ("go.mod", "module m\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.7\n"),
            ("src/App/App.csproj", "<Project><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"12.0.1\" /></ItemGroup></Project>"),
            ("big/packages.lock.json", "{\"version\":1,\"dependencies\":{\"net8.0\":{\"X\":{\"type\":\"Direct\",\"resolved\":\"1.0.0\"}" + new string(' ', 5000) + "}}}"));
        env.CloneBare("r1");

        var import = Path.Combine(env.Dir, "import");
        OsvFixtures.MakeZip(Path.Combine(import, "npm", "all.zip"), OsvFixtures.Texts(
            ("GHSA-lodash.json", OsvFixtures.Record("GHSA-lodash", "npm", "lodash", fixedIn: "4.17.21", severityVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", aliases: ["CVE-2021-23337"])),
            ("GHSA-minimist.json", OsvFixtures.Record("GHSA-minimist", "npm", "minimist", fixedIn: "1.2.6", dbSeverity: "CRITICAL", aliases: ["CVE-2021-44906"]))));
        OsvFixtures.MakeZip(Path.Combine(import, "Go", "all.zip"), OsvFixtures.Texts(("GO-1.json", OsvFixtures.Record("GO-2022-1059", "Go", "golang.org/x/text", fixedIn: "0.3.8"))));
        OsvFixtures.MakeZip(Path.Combine(import, "NuGet", "all.zip"), OsvFixtures.Texts(("N-1.json", OsvFixtures.Record("GHSA-nj", "NuGet", "Newtonsoft.Json", fixedIn: "13.0.1", dbSeverity: "HIGH"))));
        using var db = OsvFixtures.NewDb(env.Dir, new OsvFolderSource(import), configure: o => o.Ecosystems = ["npm", "Go", "NuGet"]);
        Assert.All(await db.UpdateAsync(null, CancellationToken.None), r => Assert.Equal(OsvUpdateOutcome.Updated, r.Outcome));

        var svc = new DependencyScanService(new PackageSetBuilder(new ParseLimits { MaxFileBytes = 4000 }), new DependencyAnalyzer(db));
        var rep = await svc.ScanAsync(new GitBlobSource(env.Git, "r1", baseSha), new GitBlobSource(env.Git, "r1", headSha), CancellationToken.None);

        Assert.Equal(["Newtonsoft.Json", "minimist"], rep.Introduced.Select(v => v.Name).Order(StringComparer.Ordinal));
        Assert.Equal(["golang.org/x/text", "lodash"], rep.Existing.Select(v => v.Name).Order(StringComparer.Ordinal));
        var min = rep.Introduced.Single(v => v.Name == "minimist");
        Assert.Equal((SeverityLevel.Critical, "1.2.6", DependencyKind.Direct), (min.WorstSeverity, min.FixedVersion, min.Kind));
        Assert.Equal(["CVE-2021-44906"], min.Advisories[0].Cves);
        Assert.Equal("v0.3.8", rep.Existing.Single(v => v.Name == "golang.org/x/text").FixedVersion);
        Assert.Equal("src/App/App.csproj", rep.Introduced.Single(v => v.Name == "Newtonsoft.Json").Files.Single());
        // The oversized lock file is reported, not skipped silently.
        Assert.Contains(rep.NotChecked, n => n.File == "big/packages.lock.json" && n.Reason.Contains("larger than", StringComparison.Ordinal));
        Assert.Empty(rep.MissingDatabases);
    }

    [Fact]
    public async Task Git_blob_source_validates_paths_and_reports_missing_files()
    {
        using var env = RepoEnv.Create();
        var sha = env.Origin.Commit("c", ("a/package-lock.json", "{}"), ("src/readme.md", "x"));
        env.CloneBare("r2");
        var src = new GitBlobSource(env.Git, "r2", sha);
        Assert.Contains("a/package-lock.json", await src.ListFilesAsync(CancellationToken.None));
        Assert.Null(await src.OpenAsync("nope.json", 1000, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => src.OpenAsync("../x", 1000, CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => src.OpenAsync("-rf", 1000, CancellationToken.None));
        await Assert.ThrowsAsync<BlobTooLargeException>(() => src.OpenAsync("src/readme.md", 0, CancellationToken.None));
        await Assert.ThrowsAsync<GitException>(() => new GitBlobSource(env.Git, "r2", "--upload-pack=x").ListFilesAsync(CancellationToken.None));
        await using var s = await src.OpenAsync("a/package-lock.json", 1000, CancellationToken.None);
        Assert.Equal("{}", await new StreamReader(s!).ReadToEndAsync());
    }

    [Fact]
    public async Task An_unreadable_base_commit_never_makes_everything_look_new()
    {
        var db = new FakeAdvisories().Add("npm", "x", FakeAdvisories.Adv("A", "npm", "x", "2.0.0", type: "SEMVER"));
        var head = new MemBlobSource(new Dictionary<string, string> { ["package-lock.json"] = "{\"lockfileVersion\":3,\"packages\":{\"node_modules/x\":{\"version\":\"1.0.0\"}}}" });
        var svc = new DependencyScanService(new PackageSetBuilder(), new DependencyAnalyzer(db));
        var rep = await svc.ScanAsync(new ThrowingSource(), head, CancellationToken.None);
        Assert.Empty(rep.Introduced);
        Assert.Single(rep.Existing);
        Assert.Contains(rep.NotChecked, n => n.Reason.Contains("base commit could not be read", StringComparison.Ordinal));
    }

    private static AdvisoryRecord AdvR(string id, string name, string fixedIn, SeverityLevel sev, string[]? aliases = null, string introduced = "0", bool known = true) =>
        FakeAdvisories.Adv(id, "npm", name, fixedIn, sev, known, aliases, introduced, "SEMVER");

    [Fact]
    public async Task Malicious_packages_are_critical_known_and_get_no_fixed_version()
    {
        var mal = FakeAdvisories.Adv("MAL-2026-1", "npm", "evil", "2.0.0", SeverityLevel.Medium, known: false, type: "SEMVER");
        var viaAlias = FakeAdvisories.Adv("GHSA-bad", "npm", "evil2", "2.0.0", SeverityLevel.Low, aliases: ["MAL-2026-2"], type: "SEMVER");
        var db = new FakeAdvisories().Add("npm", "evil", mal).Add("npm", "evil2", viaAlias);
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, Set(Npm("evil", "1.0.0"), Npm("evil2", "1.0.0")), CancellationToken.None);
        Assert.Equal(2, rep.Introduced.Count());
        Assert.All(rep.Vulnerable, v =>
        {
            Assert.True(v.IsMalicious);
            Assert.Equal(SeverityLevel.Critical, v.WorstSeverity);
            Assert.False(v.WorstSeverityAssumed);
            Assert.Null(v.FixedVersion); // the advice is removal, never an upgrade
            Assert.True(v.Advisories[0].IsMalicious);
        });
    }

    [Fact]
    public async Task An_upgrade_that_improves_things_is_not_introduced_and_only_new_advisories_set_the_gate()
    {
        var ids = new[] { "A", "B", "C", "D", "E" };
        var db = new FakeAdvisories();
        // A..E affect 1.0.0; only D and E also affect 1.1.0 (fixed in 1.2.0 and 1.3.0). A, B and C are fixed in 1.1.0.
        foreach (var (id, fix) in new[] { ("A", "1.1.0"), ("B", "1.1.0"), ("C", "1.1.0"), ("D", "1.2.0"), ("E", "1.3.0") })
            db.Add("npm", "pkg", AdvR(id, "pkg", fix, SeverityLevel.Critical));
        Assert.Equal(5, ids.Length);

        var better = await new DependencyAnalyzer(db).AnalyzeAsync(Set(Npm("pkg", "1.0.0")), Set(Npm("pkg", "1.1.0")), CancellationToken.None);
        var v = Assert.Single(better.Vulnerable);
        Assert.Equal(PackageStatus.Existing, v.Status);
        Assert.Empty(v.IntroducedAdvisories);
        Assert.Equal(["D", "E"], v.ExistingAdvisories.Select(a => a.Id));
        Assert.Equal("1.3.0", v.FixedVersion); // the fix still has to cover everything
        Assert.Empty(better.Introduced);

        // 1.1.0 also picks up a new, low advisory F (introduced in 1.1.0): the package is Introduced and the gate severity comes from F only.
        db.Add("npm", "pkg", AdvR("F", "pkg", "1.4.0", SeverityLevel.Low, introduced: "1.1.0"));
        var worse = await new DependencyAnalyzer(db).AnalyzeAsync(Set(Npm("pkg", "1.0.0")), Set(Npm("pkg", "1.1.0")), CancellationToken.None);
        var w = Assert.Single(worse.Introduced);
        Assert.Equal(["F"], w.IntroducedAdvisories.Select(a => a.Id));
        Assert.Equal(["D", "E"], w.ExistingAdvisories.Select(a => a.Id));
        Assert.Equal(SeverityLevel.Low, w.WorstSeverity);
        Assert.Equal(SeverityLevel.Critical, w.WorstSeverityOverall);
        Assert.Equal(["1.0.0"], w.PreviousVersions);

        // Brand-new package: everything is introduced.
        var fresh = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, Set(Npm("pkg", "1.1.0")), CancellationToken.None);
        Assert.All(fresh.Introduced.Single().Advisories, a => Assert.True(a.IsIntroduced));
        Assert.Equal(SeverityLevel.Critical, fresh.Introduced.Single().WorstSeverity);
    }

    [Fact]
    public async Task Existing_is_decided_by_id_and_alias_so_ghsa_and_cve_records_match()
    {
        var db = new FakeAdvisories()
            .Add("npm", "pkg", AdvR("GHSA-old", "pkg", "1.1.0", SeverityLevel.High, ["CVE-2024-1"]))
            .Add("npm", "pkg", AdvR("OSV-other", "pkg", "1.5.0", SeverityLevel.High, ["CVE-2024-1"], introduced: "1.1.0"));
        // 1.0.0 is affected by GHSA-old; 1.1.0 only by OSV-other, which names the same CVE: not a new problem.
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(Set(Npm("pkg", "1.0.0")), Set(Npm("pkg", "1.1.0")), CancellationToken.None);
        var v = Assert.Single(rep.Vulnerable);
        Assert.Equal(PackageStatus.Existing, v.Status);
    }

    [Fact]
    public async Task Records_sharing_an_alias_are_one_advisory_with_the_worst_severity_and_all_ids()
    {
        var db = new FakeAdvisories()
            .Add("npm", "pkg", AdvR("GHSA-aaaa", "pkg", "1.2.0", SeverityLevel.Medium, ["CVE-2024-9"]))
            .Add("npm", "pkg", AdvR("OSV-bbbb", "pkg", "1.3.0", SeverityLevel.Critical, ["CVE-2024-9", "PYSEC-1"]))
            .Add("npm", "pkg", AdvR("GHSA-cccc", "pkg", "1.4.0", SeverityLevel.Low, ["PYSEC-1"])) // chained through PYSEC-1
            .Add("npm", "pkg", AdvR("GHSA-zzzz", "pkg", "1.9.0", SeverityLevel.Low));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(PackageSet.Empty, Set(Npm("pkg", "1.0.0")), CancellationToken.None);
        var v = Assert.Single(rep.Vulnerable);
        Assert.Equal(2, v.Advisories.Count);
        var merged = v.Advisories[0];
        Assert.Equal("OSV-bbbb", merged.Id);
        Assert.Equal(["GHSA-aaaa", "GHSA-cccc", "OSV-bbbb"], merged.AllIds);
        Assert.Equal(["CVE-2024-9"], merged.Cves);
        Assert.Equal(SeverityLevel.Critical, merged.Severity);
        Assert.Equal("1.9.0", v.FixedVersion);
    }

    [Fact]
    public async Task Not_checked_items_that_were_already_there_in_the_base_commit_are_flagged()
    {
        var db = new FakeAdvisories().Present("npm");
        var baseFiles = new MemBlobSource(new Dictionary<string, string>
        {
            ["yarn.lock"] = "garbage\n",
            ["web/package-lock.json"] = "{\"lockfileVersion\":1,\"dependencies\":{\"g\":{\"version\":\"git+https://x/g.git#1\"}}}",
        });
        var head = new MemBlobSource(new Dictionary<string, string>
        {
            ["yarn.lock"] = "\n\ngarbage\n", // same problem, different line number
            ["web/package-lock.json"] = "{\"lockfileVersion\":1,\"dependencies\":{\"g\":{\"version\":\"git+https://x/g.git#1\"},\"h\":{\"version\":\"file:../h\"}}}",
        });
        var rep = await new DependencyScanService(new PackageSetBuilder(), new DependencyAnalyzer(db)).ScanAsync(baseFiles, head, CancellationToken.None);
        Assert.True(rep.NotChecked.Single(n => n.File == "yarn.lock").InBase);
        Assert.True(rep.NotChecked.Single(n => n.Package == "g").InBase);
        Assert.False(rep.NotChecked.Single(n => n.Package == "h").InBase);
    }

    [Fact]
    public async Task Unevaluable_advisories_for_a_version_already_in_base_are_flagged_too()
    {
        var gitOnly = FakeAdvisories.Adv("G", "Go", "example.com/m", "abc", type: "GIT") with
        { Affected = [new AffectedEntry("Go", "example.com/m", [new AffectedRange("GIT", [new RangeEvent("introduced", "0"), new RangeEvent("fixed", "abc")])], [])] };
        var db = new FakeAdvisories().Add("Go", "example.com/m", gitOnly);
        var same = Set(new PackageRef("Go", "example.com/m", "v1.0.0", "go.mod", 1));
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(same, same, CancellationToken.None);
        Assert.True(Assert.Single(rep.NotChecked).InBase);
        var changed = await new DependencyAnalyzer(db).AnalyzeAsync(same, Set(new PackageRef("Go", "example.com/m", "v1.0.1", "go.mod", 1)), CancellationToken.None);
        Assert.False(Assert.Single(changed.NotChecked).InBase);
    }

    [Fact]
    public async Task Hitting_the_manifest_cap_on_the_base_commit_still_lets_new_packages_gate()
    {
        var db = new FakeAdvisories().Add("npm", "x", FakeAdvisories.Adv("A", "npm", "x", "2.0.0", type: "SEMVER"));
        const string lockWithX = "{\"lockfileVersion\":3,\"packages\":{\"node_modules/x\":{\"version\":\"1.0.0\"}}}";
        var baseFiles = new MemBlobSource(new Dictionary<string, string> { ["a/package-lock.json"] = "{\"lockfileVersion\":3,\"packages\":{}}", ["b/package-lock.json"] = "{}", ["c/package-lock.json"] = "{}" });
        var head = new MemBlobSource(new Dictionary<string, string> { ["a/package-lock.json"] = lockWithX });
        var svc = new DependencyScanService(new PackageSetBuilder(maxManifests: 1), new DependencyAnalyzer(db));
        var rep = await svc.ScanAsync(baseFiles, head, CancellationToken.None);
        Assert.Single(rep.Introduced); // the cap is not "base unreadable"
        Assert.DoesNotContain(rep.NotChecked, n => n.Reason.Contains("base commit could not be read", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Large_blobs_are_read_one_at_a_time()
    {
        using var env = RepoEnv.Create();
        var line = new string('#', 99) + "\n";
        var content = string.Concat(Enumerable.Repeat(line, 175_000)); // ~17.5 MB, above the gate threshold
        var sha = env.Origin.Commit("c", ("one/yarn.lock", content), ("two/yarn.lock", content + "# x\n"), ("small/yarn.lock", "# small\n"));
        env.CloneBare("r3");
        var src = new GitBlobSource(env.Git, "r3", sha);

        var first = await src.OpenAsync("one/yarn.lock", 100_000_000, CancellationToken.None);
        var second = src.OpenAsync("two/yarn.lock", 100_000_000, CancellationToken.None);
        await Task.Delay(500);
        Assert.False(second.IsCompleted, "the second large blob must wait for the first to be disposed");
        await using (await src.OpenAsync("small/yarn.lock", 100_000_000, CancellationToken.None)) { } // small blobs are not gated
        await first!.DisposeAsync();
        await using var s2 = await second.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.NotNull(s2);
    }

    [Fact]
    public async Task Git_listing_gives_blob_ids_and_sizes_and_equal_content_shares_an_id()
    {
        using var env = RepoEnv.Create();
        var sha = env.Origin.Commit("c", ("a/yarn.lock", "# same\n"), ("b/yarn.lock", "# same\n"), ("c/yarn.lock", "# other one\n"));
        env.CloneBare("r4");
        var entries = await new GitBlobSource(env.Git, "r4", sha).ListEntriesAsync(CancellationToken.None);
        Assert.Equal(3, entries.Count);
        var (a, b, c) = (entries.Single(e => e.Path == "a/yarn.lock"), entries.Single(e => e.Path == "b/yarn.lock"), entries.Single(e => e.Path == "c/yarn.lock"));
        Assert.Equal(40, a.Id!.Length);
        Assert.Equal(a.Id, b.Id);
        Assert.NotEqual(a.Id, c.Id);
        Assert.Equal(7, a.Size);
        var set = await new PackageSetBuilder().BuildAsync(new GitBlobSource(env.Git, "r4", sha), CancellationToken.None);
        Assert.Empty(set.NotChecked);
    }

    private sealed class ThrowingSource : IBlobSource
    {
        public Task<IReadOnlyList<string>> ListFilesAsync(CancellationToken ct) => throw new GitException("boom");
        public Task<Stream?> OpenAsync(string path, long maxBytes, CancellationToken ct) => throw new GitException("boom");
    }

    // ---- scale ----
    private static string WriteBigLock(string path, int count)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(false));
        w.Write("{\n  \"name\": \"big\", \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": { \"dependencies\": { \"pkg-0\": \"1\" } }");
        for (var i = 0; i < count; i++)
            w.Write($",\n    \"node_modules/pkg-{i}\": {{ \"version\": \"{1 + (i % 7)}.{i % 13}.{i % 101}\", \"resolved\": \"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.0.0.tgz\", \"integrity\": \"sha512-{new string('a', 80)}\", \"dependencies\": {{ \"pkg-{(i + 1) % count}\": \"^1.0.0\" }} }}");
        w.Write("\n  }\n}\n");
        return path;
    }

    [Fact]
    public async Task A_hundred_thousand_package_lock_file_parses_and_checks_in_seconds_with_bounded_memory()
    {
        var root = OsvFixtures.Temp();
        var lockPath = WriteBigLock(Path.Combine(root, "package-lock.json"), 100_000);
        var size = new FileInfo(lockPath).Length;
        Assert.True(size > 20_000_000);

        var sw = Stopwatch.StartNew();
        ParseResult parsed;
        long allocated;
        using (var fs = File.OpenRead(lockPath))
        {
            var allocBefore = GC.GetAllocatedBytesForCurrentThread(); // the parse is synchronous, so this thread-local counter is not disturbed by parallel tests
            parsed = JsonLockParsers.ParsePackageLock(fs, "package-lock.json");
            allocated = GC.GetAllocatedBytesForCurrentThread() - allocBefore;
        }
        sw.Stop();
        Assert.Equal(100_000, parsed.Packages.Count);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30), $"parse took {sw.Elapsed}");
        // Streaming: allocation stays a small multiple of the file size (a DOM would retain the whole document on top of that).
        Assert.True(allocated < size * 8, $"allocated {allocated / 1024 / 1024} MB for a {size / 1024 / 1024} MB file");

        // Real SQLite lookups for 100k names, evaluated in parallel.
        var import = Path.Combine(root, "import");
        OsvFixtures.MakeZip(Path.Combine(import, "npm", "all.zip"), OsvFixtures.Texts(
            Enumerable.Range(0, 3000).Select(i => ($"A-{i}.json", OsvFixtures.Record($"GHSA-{i}", "npm", $"pkg-{i * 33}", fixedIn: "9.0.0", dbSeverity: "HIGH"))).ToArray()));
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import), configure: o => o.Ecosystems = ["npm"]);
        Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(null, CancellationToken.None))[0].Outcome);

        var head = new PackageSet(parsed.Packages, []);
        var baseSet = new PackageSet(parsed.Packages.Take(90_000).ToList(), []);
        sw.Restart();
        var rep = await new DependencyAnalyzer(db).AnalyzeAsync(baseSet, head, CancellationToken.None);
        sw.Stop();
        Assert.Equal(100_000, rep.PackagesChecked);
        Assert.Equal(3000, rep.Vulnerable.Count); // every advisory hits its package, versions are all below 9.0.0
        Assert.Equal(272, rep.Introduced.Count()); // vulnerable pkg-(33*i) is outside the 90k base for i in 2728..2999
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(60), $"analysis took {sw.Elapsed}");
    }
}
