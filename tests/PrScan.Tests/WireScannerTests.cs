using System.Diagnostics;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using PrScan.Data;
using PrScan.Dependencies;
using PrScan.Quality;
using PrScan.Scanners;

namespace PrScan.Tests;

/// <summary>Counts what the dependency analyzer asks the vulnerability database for.</summary>
public sealed class SpySource(IAdvisorySource inner) : IAdvisorySource
{
    public int Calls;
    public Task<AdvisoryLookup> FindAsync(string ecosystem, IReadOnlyCollection<string> names, CancellationToken ct) { Interlocked.Increment(ref Calls); return inner.FindAsync(ecosystem, names, ct); }
    public EcosystemStatus GetStatus(string ecosystem) { Interlocked.Increment(ref Calls); return inner.GetStatus(ecosystem); }
}

public class WireScannerTests
{
    private const string Req = "requirements.txt";
    private static readonly string[] Others = ["code", "config", "secrets", "size"];

    private static string Rec(string id, string name, string fixedIn = "2.0.0", string? summary = null, string introduced = "0") =>
        OsvFixtures.Record(id, "PyPI", name, introduced, fixedIn, dbSeverity: "HIGH").Replace($"\"sum {id}\"", System.Text.Json.JsonSerializer.Serialize(summary ?? "sum " + id));

    private static void MakeDb(string folder, params string[] records)
    {
        var entries = records.Select((r, i) => ($"R{i}.json", Encoding.UTF8.GetBytes(r)));
        OsvFixtures.MakeZip(Path.Combine(folder, "PyPI", "all.zip"), entries);
    }

    /// <summary>A repo whose main has requirements.txt (baseReq) and whose feature has headReq, with the given scanners on.</summary>
    private static async Task<(Harness H, string Folder)> NewAsync(string baseReq, string headReq, string[] records, string[] on, Action<IServiceCollection>? configure = null, (string, string)[]? extra = null)
    {
        var folder = OsvFixtures.Temp();
        MakeDb(folder, records);
        var h = await Harness.CreateAsync(new() { ["PrScan:Osv:LocalFolder"] = folder, ["PrScan:Osv:Ecosystems:0"] = "PyPI" }, standardRepo: false, configure: configure, builtIn: true);
        h.MainSha = h.Git.Commit("base", [("src/app.cs", "class A { }\n"), (Req, baseReq), .. (extra ?? []).Select(x => (x.Item1, (string?)x.Item2))]);
        h.Git.Run("checkout", "-q", "-b", "feature");
        h.FeatureSha = h.Git.Commit("feature", (Req, headReq));
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha;
        h.Ado.TargetCommit = h.MainSha;
        h.Ado.Changes["/" + Req] = 21;
        h.Llm.Script = (_, _) => LlmReply.Submit("ok", []);
        var off = h.Get<IEnumerable<IScanner>>().Select(s => s.Id).Where(i => !on.Contains(i));
        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, true, off);
        await h.Get<OsvDatabase>().UpdateAsync(null, default);
        return (h, folder);
    }

    private static string Comment(Harness h, FindingRow r) => h.Ado.Thread((int)r.ThreadId!)!["comments"]![0]!["content"]!.ToString();

    [Fact]
    public async Task An_introduced_vulnerable_package_fails_the_PR_with_a_comment_on_its_line()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\nbadlib==1.0.0\n", [Rec("PYSEC-1", "badlib")], ["dependencies"]);
        await using var _h = h;
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var f = Assert.Single(await h.Findings());
        Assert.Equal(("dependencies", "vulnerable-dependency", "security", "high", false, true, 2), (f.Source, f.RuleId, f.Category, f.Severity, f.Existing, f.Anchored, f.Line));
        Assert.Equal(Req, f.File);
        Assert.Equal("badlib 1.0.0 has 1 known vulnerability (fix: 2.0.0)", f.Title);
        var t = Assert.Single(h.Ado.FindingThreads());
        Assert.Equal(2, (int)t["threadContext"]!["rightFileStart"]!["line"]!);
        var text = Comment(h, f);
        Assert.Contains("PYSEC-1", text, StringComparison.Ordinal);
        Assert.Contains("Upgrade badlib to 2.0.0 or later", text, StringComparison.Ordinal);
        Assert.Empty(scan.WarningList);
    }

    [Fact]
    public async Task An_upgrade_that_only_reduces_the_advisories_passes_and_the_rest_is_report_only()
    {
        var (h, _) = await NewAsync("badlib==1.0.0\n", "badlib==1.2.0\n", [Rec("PYSEC-A", "badlib"), Rec("PYSEC-B", "badlib", "1.1.0")], ["dependencies"]);
        await using var _h = h;
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var f = Assert.Single(await h.Findings());
        Assert.True(f.Existing);
        Assert.Null(f.ThreadId);
        Assert.Empty(h.Ado.FindingThreads());
        var counts = await new WebQueries(h.Get<Db>()).OpenCountsAsync([scan.Id]);
        Assert.False(counts.ContainsKey(scan.Id)); // existing problems are never counted as open
    }

    [Fact]
    public async Task A_malicious_package_is_critical_and_says_to_treat_the_machine_as_compromised()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\nevilpkg==9.9.9\n",
            ["{\"id\":\"MAL-2026-1\",\"modified\":\"2026-01-01T00:00:00Z\",\"summary\":\"Malicious code in evilpkg\",\"affected\":[{\"package\":{\"ecosystem\":\"PyPI\",\"name\":\"evilpkg\"},\"versions\":[\"9.9.9\"]}]}"], ["dependencies"]);
        await using var _h = h;
        Assert.Equal("failed", (await h.ScanAsync()).Status);
        var f = Assert.Single(await h.Findings());
        Assert.Equal(("malicious-package", "critical"), (f.RuleId, f.Severity));
        Assert.Contains("compromised", Comment(h, f), StringComparison.Ordinal);
        Assert.Contains("Remove", Comment(h, f), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_missing_database_is_a_warning_not_a_failure_and_open_findings_stay_open()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\nbadlib==1.0.0\n", [Rec("PYSEC-1", "badlib")], ["dependencies"]);
        await using var _h = h;
        Assert.Equal("failed", (await h.ScanAsync()).Status);
        File.Delete(h.Get<OsvDatabase>().PathFor("PyPI"));
        h.PushFeature("more", (Req, "flask==1.0\nbadlib==1.0.0\nother==1.0\n"));
        var scan = await h.ScanAsync();
        Assert.NotEqual("error", scan.Status);
        Assert.Contains(scan.WarningList, w => w.Contains("Dependencies were NOT checked: the PyPI vulnerability database is missing", StringComparison.Ordinal));
        var f = Assert.Single(await h.Findings());
        Assert.Equal("open", f.State); // not "fixed" just because nothing could be checked
        Assert.Contains("NOT checked", h.Ado.SummaryThreads().Single()["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Hostile_advisory_text_is_neutralized_like_model_text()
    {
        const string evil = "<script>alert(1)</script> [click](http://evil.example/x) @everyone ![i](http://evil.example/i.png)\\n### Injected heading";
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\nbadlib==1.0.0\n", [Rec("PYSEC-1", "badlib", summary: evil.Replace("\\n", "\n"))], ["dependencies"]);
        await using var _h = h;
        await h.ScanAsync();
        var f = Assert.Single(await h.Findings());
        var text = Comment(h, f);
        Assert.DoesNotContain("<script>", text, StringComparison.Ordinal);
        Assert.DoesNotContain("](http://evil", text, StringComparison.Ordinal);
        Assert.DoesNotContain("![", text, StringComparison.Ordinal);
        Assert.DoesNotContain(" @everyone", text, StringComparison.Ordinal);
        Assert.DoesNotContain("\n### Injected", text, StringComparison.Ordinal);
        Assert.Contains("Injected heading", f.Body.Split('\n').Single(l => l.StartsWith("- PYSEC-1", StringComparison.Ordinal)), StringComparison.Ordinal); // one line, no new heading
    }

    [Fact]
    public async Task A_waiver_covers_neither_another_version_nor_a_new_advisory()
    {
        var (h, folder) = await NewAsync("flask==1.0\n", "flask==1.0\nbadlib==1.0.0\n", [Rec("PYSEC-1", "badlib")], ["dependencies"]);
        await using var _h = h;
        await h.ScanAsync();
        var first = Assert.Single(await h.Findings());
        h.Ado.PersonSetsStatus((int)first.ThreadId!, "wontFix", "Alice");
        Assert.Equal("succeeded", (await h.ScanAsync(rescan: true)).Status);

        // another version, still affected: a new finding that nobody waived
        h.PushFeature("bump", (Req, "flask==1.0\nbadlib==1.1.0\n"));
        Assert.Equal("failed", (await h.ScanAsync()).Status);
    }

    [Fact]
    public async Task A_waiver_does_not_cover_a_new_advisory_for_the_same_version()
    {
        var (h, folder) = await NewAsync("flask==1.0\n", "flask==1.0\nbadlib==1.0.0\n", [Rec("PYSEC-1", "badlib")], ["dependencies"]);
        await using var _h = h;
        await h.ScanAsync();
        h.Ado.PersonSetsStatus((int)Assert.Single(await h.Findings()).ThreadId!, "wontFix", "Alice");
        Assert.Equal("succeeded", (await h.ScanAsync(rescan: true)).Status);
        MakeDb(folder, Rec("PYSEC-1", "badlib"), Rec("PYSEC-2", "badlib"));
        await h.Get<OsvDatabase>().UpdateAsync(null, default);
        Assert.Equal("failed", (await h.ScanAsync(rescan: true)).Status);
    }

    [Fact]
    public async Task No_manifest_in_the_change_means_no_database_access_and_no_warning()
    {
        var spy = (SpySource?)null;
        var (h, _) = await NewAsync("badlib==1.0.0\n", "badlib==1.0.0\n", [Rec("PYSEC-1", "badlib")], ["dependencies"], s =>
        {
            s.RemoveAll<DependencyAnalyzer>();
            s.AddSingleton(sp => new DependencyAnalyzer(spy = new SpySource(sp.GetRequiredService<OsvDatabase>())));
        });
        await using var _h = h;
        h.PushFeature("code only", ("src/app.cs", "class A { int x; }\n"));
        // the feature branch has the same requirements.txt as main: the PR changes no manifest
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Empty(scan.WarningList);
        Assert.True(spy is null || spy.Calls == 0);
        Assert.Empty(await h.Findings());
    }

    [Fact]
    public async Task Quality_findings_never_fail_by_default_and_do_when_the_repo_opts_in()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\n", [], ["quality"]);
        await using var _h = h;
        h.PushFeature("js", ("src/a.js", "function f() {\n  console.log(\"x\");\n}\n"));
        h.Ado.Changes["/src/a.js"] = 22;
        await h.Get<RepoStore>().UpdateSettingsAsync(h.Ado.RepoId, true, null, "low", false);
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var f = Assert.Single(await h.Findings());
        Assert.Equal(("quality", "js.console-log", "quality"), (f.Source, f.RuleId, f.Category));
        await h.Get<RepoStore>().SetQualityGateAsync(h.Ado.RepoId, true);
        Assert.Equal("failed", (await h.ScanAsync(rescan: true)).Status);
    }

    [Fact]
    public async Task At_most_ten_quality_comments_and_the_set_is_stable_over_three_scans()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\n", [], ["quality"]);
        await using var _h = h;
        string F(int i) => $"src/f{i:00}.js";
        const string code = "function f() {\n  console.log(\"x\");\n}\n";
        h.PushFeature("many", [.. Enumerable.Range(1, 15).Select(i => (F(i), (string?)code))]);
        for (var i = 1; i <= 15; i++) h.Ado.Changes["/" + F(i)] = 30 + i;

        var s1 = await h.ScanAsync();
        Assert.Equal("succeeded", s1.Status);
        var rows1 = (await h.Findings()).Where(r => r.RuleId == "js.console-log").ToList();
        Assert.Equal(15, rows1.Count);
        var commented1 = rows1.Where(r => r.ThreadId is not null).Select(r => r.File).Order().ToList();
        Assert.Equal(10, commented1.Count);
        Assert.Equal(10, h.Ado.FindingThreads().Count);
        Assert.Contains("Quality findings without a comment: 5", h.Ado.SummaryThreads().Single()["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);

        h.PushFeature("unrelated", ("src/app.cs", "class A { int y; }\n"));
        await h.ScanAsync();
        var rows2 = (await h.Findings()).Where(r => r.RuleId == "js.console-log").ToList();
        Assert.Equal(commented1, rows2.Where(r => r.ThreadId is not null).Select(r => r.File).Order().ToList());
        Assert.Equal(10, h.Ado.FindingThreads().Count);
        Assert.All(h.Ado.FindingThreads(), t => Assert.Equal("active", t["status"]!.ToString()));

        // a commented finding is fixed: its thread closes and the freed slot goes to the most serious uncommented one
        var fixedFile = commented1[0];
        h.PushFeature("fix", (fixedFile, "function f() {\n  return 1;\n}\n"));
        await h.ScanAsync();
        var rows3 = (await h.Findings()).Where(r => r.RuleId == "js.console-log").ToList();
        Assert.Equal("fixed", rows3.Single(r => r.File == fixedFile).State);
        var open3 = rows3.Where(r => r.State == "open" && r.ThreadId is not null).Select(r => r.File).ToList();
        Assert.Equal(10, open3.Count);
        Assert.True(commented1.Skip(1).All(open3.Contains)); // nothing that had a thread lost it
        Assert.Equal(11, h.Ado.FindingThreads().Count);
        Assert.Equal(1, h.Ado.FindingThreads().Count(t => t["status"]!.ToString() == "fixed"));
    }

    [Fact]
    public async Task Many_hits_of_one_rule_in_a_file_do_not_look_fixed_when_lines_are_added_above()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\n", [], ["quality"]);
        await using var _h = h;
        string Code(int n) => "function f() {\n" + string.Concat(Enumerable.Range(1, n).Select(i => $"  console.log(\"x{i}\");\n")) + "}\n";
        h.PushFeature("twelve", ("src/a.js", Code(12)));
        h.Ado.Changes["/src/a.js"] = 22;
        await h.ScanAsync();
        Assert.Equal(12, (await h.Findings()).Count);
        h.PushFeature("more", ("src/a.js", "function g() {\n  console.log(\"new\");\n}\n" + Code(12)));
        await h.ScanAsync();
        var rows = await h.Findings();
        Assert.Equal(13, rows.Count);
        Assert.All(rows, r => Assert.Equal("open", r.State));
        Assert.All(h.Ado.FindingThreads(), t => Assert.Equal("active", t["status"]!.ToString()));
    }

    [Fact]
    public async Task One_problem_gives_one_finding_when_code_and_quality_rules_both_run()
    {
        var (h, _) = await NewAsync("flask==1.0\n", "flask==1.0\n", [], ["code", "quality"]);
        await using var _h = h;
        h.PushFeature("dbg", ("src/a.js", "function f() {\n  debugger;\n}\n"), ("src/b.py", "def f():\n    breakpoint()\n    import pdb\n    pdb.set_trace()\n"),
            ("src/c.cs", "class C\n{\n    void M()\n    {\n        System.Diagnostics.Debugger.Break();\n    }\n}\n"));
        await h.ScanAsync();
        var rows = await h.Findings();
        foreach (var g in rows.GroupBy(r => (r.File, r.Line))) Assert.Single(g);
        Assert.Equal(5, rows.Count); // js debugger, py breakpoint, py import pdb, py set_trace, C# Debugger.Break
        Assert.All(rows, r => Assert.Equal("code", r.Source));
    }

    private static string[] Lines(string code) => code.Split('\n');

    [Fact]
    public void No_line_is_reported_by_both_a_code_rule_and_a_quality_rule()
    {
        var catalog = new RuleCatalog();
        var quality = QualityJsRuleTests.AllCases().Concat(QualityCSharpRuleTests.AllCases()).Concat(QualityPythonRuleTests.AllCases()).Where(c => c.Hit).ToList();
        List<string> both = [];
        foreach (var c in quality)
        {
            var lines = Lines(c.Code);
            var q = Q.Run(c.Path, c.Code).Results.Select(r => r.Line).ToHashSet();
            foreach (var (rule, line) in catalog.Evaluate("code", c.Path, lines, _ => true, default))
                if (q.Contains(line)) both.Add($"{rule.Id} and a quality rule on line {line} of: {c.Code}");
        }
        // the other direction: every example a code rule must match, run through the quality rules
        string Path(string lang) => lang switch { "js" => "a.js", "ts" => "a.ts", "cs" => "a.cs", "py" => "a.py", _ => "" };
        foreach (var rule in catalog.Rules.Where(r => r.Scanner == "code"))
            foreach (var lang in rule.Languages.Where(l => Path(l).Length > 0))
                foreach (var ex in rule.Matches)
                {
                    var o = Q.Run(Path(lang), ex);
                    if (o.Analyzed && o.Results.Count > 0) both.Add($"{rule.Id} example also reported by {o.Results[0].RuleId}: {ex}");
                }
        Assert.True(both.Count == 0, string.Join("\n", both));
    }

    [Fact]
    public void Quality_rule_ids_have_no_debugger_rules()
    {
        Assert.DoesNotContain(QualityRules.All, r => r.Id is "js.debugger" or "py.breakpoint");
    }

    [Fact]
    public async Task A_20_MB_lock_file_in_base_and_head_is_checked_inside_the_scanner_timeout()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable("PRSCAN_BIG_LOCK") == "1", "set PRSCAN_BIG_LOCK=1 to run the 20 MB timing check");
        string Lock(int n)
        {
            var sb = new StringBuilder("{\n  \"name\": \"big\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": { \"name\": \"big\", \"version\": \"1.0.0\" }");
            for (var i = 0; i < n; i++)
                sb.Append($",\n    \"node_modules/pkg-{i}\": {{ \"version\": \"1.{i % 50}.0\", \"resolved\": \"https://registry.npmjs.org/pkg-{i}/-/pkg-{i}-1.{i % 50}.0.tgz\", \"integrity\": \"sha512-{new string('a', 80)}\", \"license\": \"MIT\" }}");
            return sb.Append("\n  }\n}\n").ToString();
        }
        var baseLock = Lock(85_000);
        Assert.True(baseLock.Length > 20_000_000, baseLock.Length.ToString());
        var folder = OsvFixtures.Temp();
        OsvFixtures.MakeZip(Path.Combine(folder, "npm", "all.zip"), [("R0.json", Encoding.UTF8.GetBytes(OsvFixtures.Record("GHSA-big", "npm", "pkg-5", "0", "9.0.0")))]);
        await using var h = await Harness.CreateAsync(new() { ["PrScan:Osv:LocalFolder"] = folder, ["PrScan:Osv:Ecosystems:0"] = "npm", ["PrScan:Scan:ScannerTimeoutSeconds"] = "600" }, standardRepo: false, builtIn: true);
        h.MainSha = h.Git.Commit("base", ("package-lock.json", baseLock));
        h.Git.Run("checkout", "-q", "-b", "feature");
        h.FeatureSha = h.Git.Commit("feature", ("package-lock.json", baseLock.Replace("\"node_modules/pkg-7\": { \"version\": \"1.7.0\"", "\"node_modules/pkg-7\": { \"version\": \"1.8.0\"")));
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha; h.Ado.TargetCommit = h.MainSha;
        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, true, h.Get<IEnumerable<IScanner>>().Select(s => s.Id).Where(i => i != "dependencies"));
        await h.Get<OsvDatabase>().UpdateAsync(null, default);
        var sw = Stopwatch.StartNew();
        var scan = await h.ScanAsync();
        Console.WriteLine($"20 MB lock file in base and head: {sw.Elapsed.TotalSeconds:F1} s, status {scan.Status}, error {scan.Error}");
        if (Environment.GetEnvironmentVariable("PRSCAN_BIG_LOCK_LOG") is { Length: > 0 } log) File.AppendAllText(log, $"{sw.Elapsed.TotalSeconds:F1} s, {baseLock.Length / 1e6:F1} MB, status {scan.Status}\n");
        Assert.NotEqual("error", scan.Status);
    }
}
