using System.Text.Json;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Tests;

public class DiffParserTests
{
    private const string Diff = """
        diff --git a/src/app.cs b/src/app.cs
        index 111..222 100644
        --- a/src/app.cs
        +++ b/src/app.cs
        @@ -5,4 +5,6 @@ class App
             static void Main()
             {
        +        var a = 1;
        +        var b = 2;
                 Console.WriteLine("hi");
             }
        diff --git a/old.txt b/old.txt
        deleted file mode 100644
        index 333..000
        --- a/old.txt
        +++ /dev/null
        @@ -1,2 +0,0 @@
        -x
        -y
        diff --git a/img.png b/img.png
        index 1..2 100644
        Binary files a/img.png and b/img.png differ
        diff --git a/my file.txt b/my file.txt
        new file mode 100644
        --- /dev/null
        +++ b/my file.txt	
        @@ -0,0 +1 @@
        +--- looks like a header
        \ No newline at end of file
        """;

    [Fact]
    public void Parses_files_hunks_and_new_side_line_numbers()
    {
        var files = DiffParser.Parse(Diff.ReplaceLineEndings("\n"));
        Assert.Equal(4, files.Count);
        var app = files[0];
        Assert.Equal("src/app.cs", app.Path);
        var added = app.Hunks[0].Lines.Where(l => l.Kind == '+').ToList();
        Assert.Equal([7, 8], added.Select(l => l.NewLine!.Value));
        Assert.True(app.Hunks[0].ContainsNewLine(7));
        Assert.False(app.Hunks[0].ContainsNewLine(11));
        Assert.True(files[1].Deleted);
        Assert.True(files[2].Binary);
        Assert.Equal("my file.txt", files[3].Path);
        Assert.Equal("--- looks like a header", files[3].Hunks[0].Lines[0].Text);
    }

    [Fact]
    public void Skip_rules_record_reasons()
    {
        var files = DiffParser.Parse(Diff.ReplaceLineEndings("\n"));
        files.Add(new DiffFile("web/package-lock.json", false, false, false, [new Hunk(1, 1, 1, 1, [new DiffLine('+', 1, "x")])]));
        files.Add(new DiffFile("a/b/c.min.js", false, false, false, [new Hunk(1, 1, 1, 1, [new DiffLine('+', 1, "x")])]));
        files.Add(new DiffFile("only-removed.cs", false, false, false, [new Hunk(1, 1, 1, 0, [new DiffLine('-', null, "x")])]));
        var (kept, skipped) = SkipRules.Apply(files, ScanOptions.DefaultSkipGlobs);
        Assert.Equal(["src/app.cs", "my file.txt"], kept.Select(f => f.Path));
        Assert.Contains(skipped, s => s.Path == "old.txt" && s.Reason == "deleted file");
        Assert.Contains(skipped, s => s.Path == "img.png" && s.Reason == "binary file");
        Assert.Contains(skipped, s => s.Path == "web/package-lock.json" && s.Reason.StartsWith("matches skip pattern"));
        Assert.Contains(skipped, s => s.Path == "a/b/c.min.js");
        Assert.Contains(skipped, s => s.Path == "only-removed.cs" && s.Reason == "deletions only");
    }
}

public class BatcherTests
{
    private static DiffFile File(string path, int hunks, int linesPerHunk) => new(path, false, false, false,
        Enumerable.Range(0, hunks).Select(h => new Hunk(h * 100 + 1, linesPerHunk, h * 100 + 1, linesPerHunk,
            Enumerable.Range(0, linesPerHunk).Select(i => new DiffLine('+', h * 100 + 1 + i, new string('x', 60))).ToList())).ToList());

    [Fact]
    public void Packs_files_into_batches_that_fit()
    {
        var files = Enumerable.Range(0, 6).Select(i => File($"f{i}.cs", 1, 20)).ToList();
        var one = Batcher.Estimate(files[0]);
        var batches = Batcher.Pack(files, one * 2 + 10);
        Assert.Equal(3, batches.Count);
        Assert.Equal(6, batches.Sum(b => b.Files.Count));
    }

    [Fact]
    public void Splits_a_large_file_by_hunk()
    {
        var big = File("big.cs", 6, 20);
        var hunkSize = Batcher.Estimate(DiffParser.RenderHunk(big.Hunks[0])) + 10;
        var batches = Batcher.Pack([big], hunkSize * 2 + 5);
        Assert.True(batches.Count >= 3);
        Assert.All(batches, b => Assert.All(b.Files, f => Assert.Equal("big.cs", f.Path)));
        Assert.Equal(6, batches.SelectMany(b => b.Files).Sum(f => f.Hunks.Count));
    }

    [Fact]
    public void A_hunk_that_cannot_fit_is_an_error_not_a_skip()
    {
        var big = File("big.cs", 1, 200);
        var ex = Assert.Throws<ScanFailedException>(() => Batcher.Pack([big], 500));
        Assert.Contains("big.cs", ex.Message);
    }
}

public class ValidatorTests
{
    private static (Submission? Ok, List<string> Errors) V(string json, params long[] ids) =>
        SubmissionValidator.Validate(JsonDocument.Parse(json).RootElement, ids.ToHashSet());

    private const string Good = """{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null}""";

    [Fact]
    public void Accepts_a_valid_submission()
    {
        var (ok, errors) = V($$"""{"summary":"s","findings":[{{Good}}],"previous":[{"id":5,"state":"fixed"}]}""", 5);
        Assert.Empty(errors);
        Assert.Single(ok!.Findings);
        Assert.Equal("fixed", ok.Claims[0].State);
    }

    [Theory]
    [InlineData("""{"severity":"urgent","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null}""")]
    [InlineData("""{"severity":"high","category":"style","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":0,"title":"t","explanation":"e","suggestion":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":"3","title":"t","explanation":"e","suggestion":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"","explanation":"e","suggestion":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null,"extra":1}""")]
    public void Rejects_malformed_findings(string finding)
    {
        var (ok, errors) = V($$"""{"summary":"s","findings":[{{finding}}],"previous":[]}""");
        Assert.Null(ok);
        Assert.NotEmpty(errors);
    }

    [Fact]
    public void Enforces_length_limits_and_known_ids()
    {
        var longTitle = new string('t', 121);
        Assert.NotEmpty(V($$"""{"summary":"s","findings":[{"severity":"low","category":"bug","file":"a","line":1,"title":"{{longTitle}}","explanation":"e","suggestion":null}],"previous":[]}""").Errors);
        var longBody = new string('b', 4001);
        Assert.NotEmpty(V($$"""{"summary":"s","findings":[{"severity":"low","category":"bug","file":"a","line":1,"title":"t","explanation":"{{longBody}}","suggestion":null}],"previous":[]}""").Errors);
        Assert.NotEmpty(V("""{"summary":"s","findings":[],"previous":[{"id":99,"state":"fixed"}]}""", 1).Errors);
        Assert.NotEmpty(V("""{"summary":"s","findings":[]}""").Errors);
    }
}

public class AnchoringAndMatchingTests
{
    private static DiffFile File() => new("a.cs", false, false, false,
        [new Hunk(10, 3, 10, 4, [new DiffLine(' ', 10, "int  x = 1;"), new DiffLine('+', 11, "var q = Run( y );"), new DiffLine('+', 12, "return;"), new DiffLine(' ', 13, "}")])]);

    private static RawFinding R(int line, string title = "t", string file = "a.cs", string cat = "bug", string sev = "high") =>
        new(sev, cat, file, line, title, "body", null);

    [Fact]
    public void Anchors_only_changed_files_and_lines_inside_hunks()
    {
        var a = Anchoring.Anchor([R(11), R(50), R(11, file: "other.cs")], [File()]);
        Assert.True(a[0].Anchored);
        Assert.Equal("var q = Run( y );", "var q = Run( y );");
        Assert.Equal("var q = Run( y );", a[0].LineText);
        Assert.False(a[1].Anchored);
        Assert.False(a[2].Anchored);
    }

    [Fact]
    public void Fingerprint_ignores_whitespace_and_separates_duplicates()
    {
        var f1 = Anchoring.Anchor([R(11)], [File()])[0].Fingerprint;
        var shifted = new DiffFile("a.cs", false, false, false, [new Hunk(20, 1, 20, 2, [new DiffLine('+', 21, "var   q = Run(  y );")])]);
        Assert.Equal(f1, Anchoring.Anchor([R(21)], [shifted])[0].Fingerprint);
        var two = Anchoring.Anchor([R(11, "one"), R(11, "two")], [File()]);
        Assert.NotEqual(two[0].Fingerprint, two[1].Fingerprint);
    }

    private static DiffView View(DiffFile file, params string[] skipped) =>
        new([file], new HashSet<string>([file.Path, .. skipped]), new HashSet<string>(skipped));

    private static FindingRow Row(long id, string fp, string file = "a.cs", string lineText = "var q = Run( y );", string state = "open", long lastScan = 1, bool waived = false, string lastSeen = "c0", bool anchored = true) =>
        new(id, "r", 1, fp, "high", "bug", file, 11, lineText, "t", "b", null, anchored, state, 1, lastScan, 100 + id, 500 + id, "active", waived, null, false, null, lastSeen);

    [Fact]
    public async Task Matches_by_fingerprint_then_by_file_and_line_and_keeps_waived()
    {
        var found = Anchoring.Anchor([R(11, "reworded")], [File()]);
        var earlier = new[] { Row(7, "old-fp", waived: true) }; // same file and normalized line, different fingerprint
        var rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", earlier, found, [], View(File()), _ => Task.FromResult<bool?>(false));
        var r = Assert.Single(rows);
        Assert.Equal(7, r.Id);
        Assert.True(r.Waived);
        Assert.Equal("reworded", r.Title);
        Assert.Equal(100 + 7, r.ThreadId);
    }

    [Fact]
    public async Task Unmentioned_finding_stays_open_and_a_fixed_claim_needs_a_changed_file()
    {
        var earlier = new[] { Row(1, "fp1", lineText: "return;") };
        var claim = new[] { new PreviousClaim(1, "fixed") };
        // File unchanged since the finding was last seen: claim rejected.
        var rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", earlier, [], claim, View(File()), _ => Task.FromResult<bool?>(false));
        Assert.Equal("open", Assert.Single(rows).State);
        // File changed: claim accepted.
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", earlier, [], claim, View(File()), _ => Task.FromResult<bool?>(true));
        Assert.Equal("fixed", Assert.Single(rows).State);
        // Unknown (old commit gone): stays open.
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", earlier, [], claim, View(File()), _ => Task.FromResult<bool?>(null));
        Assert.Equal("open", Assert.Single(rows).State);
        // Not mentioned at all: stays open.
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", earlier, [], [], View(File()), _ => Task.FromResult<bool?>(true));
        Assert.Equal("open", Assert.Single(rows).State);
    }

    [Fact]
    public async Task Finding_is_fixed_when_its_file_or_line_left_the_diff()
    {
        var gone = new[] { Row(1, "fp1", file: "removed.cs") };
        var rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", gone, [], [], View(File()), _ => Task.FromResult<bool?>(false));
        Assert.Equal("fixed", rows[0].State);
        var lineGone = new[] { Row(2, "fp2", lineText: "this line no longer exists") };
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", lineGone, [], [], View(File()), _ => Task.FromResult<bool?>(false));
        Assert.Equal("fixed", rows[0].State);
    }

    private static Task<bool?> Yes(FindingRow _) => Task.FromResult<bool?>(true);

    [Fact]
    public async Task Present_claim_beats_every_automatic_fixed_and_updates_last_seen()
    {
        var gone = Row(1, "fp1", lineText: "this line no longer exists");
        var rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [gone], [], [new PreviousClaim(1, "present")], View(File()), Yes);
        Assert.Equal(("open", "c1"), (rows[0].State, rows[0].LastSeenCommit));
        // File gone from the diff entirely: still open when the model says present.
        var removed = Row(2, "fp2", file: "removed.cs");
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [removed], [], [new PreviousClaim(2, "present")], View(File()), Yes);
        Assert.Equal("open", rows[0].State);
        // Batches disagree about one id: present wins.
        var one = Row(3, "fp3", lineText: "return;");
        rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [one], [], [new PreviousClaim(3, "fixed"), new PreviousClaim(3, "present")], View(File()), Yes);
        Assert.Equal("open", rows[0].State);
    }

    [Fact]
    public async Task Last_seen_stays_put_when_not_mentioned_and_is_what_the_file_check_compares_against()
    {
        var e = Row(1, "fp1", lineText: "return;", lastSeen: "c0");
        FindingRow? asked = null;
        var rows = await Reconciler.ReconcileAsync(5, "r", 1, "c1", [e], [], [], View(File()), r => { asked = r; return Task.FromResult<bool?>(true); });
        Assert.Equal("c0", rows[0].LastSeenCommit);
        Assert.Equal("open", rows[0].State);
        Assert.Null(asked); // not claimed fixed: nothing to check
        rows = await Reconciler.ReconcileAsync(6, "r", 1, "c2", [rows[0]], [], [new PreviousClaim(1, "fixed")], View(File()), r => { asked = r; return Task.FromResult<bool?>(true); });
        Assert.Equal("c0", asked!.LastSeenCommit);
        Assert.Equal("fixed", rows[0].State);
    }

    [Fact]
    public async Task Unanchored_findings_outside_the_diff_stay_open_until_the_model_says_fixed_and_the_commit_moved()
    {
        var u = Row(1, "fp1", file: "README.md", lineText: "", anchored: false, lastSeen: "c0");
        var none = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [u], [], [], View(File()), Yes);
        Assert.Equal("open", none[0].State);
        var claimed = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [u], [], [new PreviousClaim(1, "fixed")], View(File()), Yes);
        Assert.Equal("fixed", claimed[0].State);
        var same = await Reconciler.ReconcileAsync(2, "r", 1, "c0", [u], [], [new PreviousClaim(1, "fixed")], View(File()), Yes);
        Assert.Equal("open", same[0].State); // same commit as last seen: nothing changed
    }

    [Fact]
    public async Task A_finding_in_a_skipped_file_that_is_still_in_the_diff_stays_open()
    {
        var f = Row(1, "fp1", file: "package-lock.json", lineText: "x");
        var rows = await Reconciler.ReconcileAsync(2, "r", 1, "c1", [f], [], [new PreviousClaim(1, "fixed")],
            new DiffView([File()], new HashSet<string>(["a.cs", "package-lock.json"]), new HashSet<string>(["package-lock.json"])), Yes);
        Assert.Equal("open", rows[0].State);
    }

    [Fact]
    public void Gate_counts_open_unwaived_findings_at_or_above_the_threshold()
    {
        FindingRow F(string sev, string state = "open", bool waived = false, bool anchored = true) =>
            Row(1, "x") with { Severity = sev, State = state, Waived = waived, Anchored = anchored };
        Assert.False(Gate.Fails([F("medium")], "high"));
        Assert.True(Gate.Fails([F("high")], "high"));
        Assert.True(Gate.Fails([F("critical", anchored: false)], "high"));
        Assert.False(Gate.Fails([F("critical", waived: true)], "high"));
        Assert.False(Gate.Fails([F("critical", state: "fixed")], "high"));
        Assert.True(Gate.Fails([F("low")], "low"));
    }
}

public class MarkdownTests
{
    [Fact]
    public void Neutralizes_html_images_links_and_mentions()
    {
        var o = MarkdownSanitizer.Neutralize("<script>alert(1)</script> ![x](http://evil/p.png) [click](http://evil/a) @alice @<11111111-1111-1111-1111-111111111111> mail a@b.com http://evil/z");
        Assert.DoesNotContain("<script>", o);
        Assert.DoesNotContain("![", o);
        Assert.DoesNotContain("](", o);
        Assert.DoesNotContain("@alice", o);
        Assert.DoesNotContain("@<", o);
        Assert.Contains("&lt;script>", o);
        Assert.Contains("[image: x]", o);
        Assert.Contains("click (`http://evil/a`)", o);
        Assert.Contains("a@b.com", o);
        Assert.Contains("`http://evil/z`", o);
    }

    [Fact]
    public void Unclosed_fences_and_spans_across_blank_lines_are_not_code()
    {
        var mention = "@<11111111-1111-1111-1111-111111111111>";
        var a = MarkdownSanitizer.Neutralize("a ``` <img src=x onerror=alert(1)> " + mention);
        Assert.DoesNotContain("<img", a);
        Assert.DoesNotContain("@<", a, StringComparison.Ordinal);
        var b = MarkdownSanitizer.Neutralize("`x\n\n<img src=x>\n\n" + mention + "\n\n`");
        Assert.DoesNotContain("<img", b);
        Assert.DoesNotContain("@<", b, StringComparison.Ordinal);
        var c = MarkdownSanitizer.Neutralize("```\n<img src=x>\n" + mention + "\n```\n");
        Assert.DoesNotContain("@<", c, StringComparison.Ordinal); // broken even inside a real fence
    }

    [Fact]
    public void Work_item_and_pr_references_cannot_link_or_notify()
    {
        var o = MarkdownSanitizer.Neutralize("see #123 and !45, issue#9 stays, `#7` in code, # heading");
        Assert.DoesNotContain("#123", o, StringComparison.Ordinal);
        Assert.DoesNotContain("!45", o, StringComparison.Ordinal);
        Assert.Contains("&#35;123", o);
        Assert.Contains("&#33;45", o);
        Assert.Contains("`#7`", o);
        Assert.Contains("# heading", o);
    }

    [Fact]
    public void Leaves_code_alone()
    {
        var o = MarkdownSanitizer.Neutralize("use `a < b && @x` and\n```\n<div>@y</div>\n```\n");
        Assert.Contains("`a < b && @x`", o);
        Assert.Contains("<div>@y</div>", o);
    }
}

public class OptionsTests
{
    private static PrScanOptions Good() => new()
    {
        PublicBaseUrl = "https://prscan.example/app", DataDirectory = Path.GetTempPath(), DefaultProvider = "p",
        Ado = new AdoOptions { CollectionUrl = "https://ado.example/tfs/Default", Pat = "PAT-SECRET-VALUE", HookUser = "u", HookPassword = "0123456789abcdef" },
        Providers = { ["p"] = new ProviderOptions { Type = "OpenAI", BaseUrl = "http://strata.internal/v1", Model = "m" } },
    };

    private static ValidateOptionsResult V(PrScanOptions o) => new PrScanOptionsValidator().Validate(null, o);

    [Fact] public void Good_settings_pass() => Assert.True(V(Good()).Succeeded);

    [Fact]
    public void Bad_settings_are_named_and_secrets_never_printed()
    {
        var o = Good();
        o.Ado.CollectionUrl = "http://ado.example/";
        o.Ado.HookPassword = "short";
        o.DefaultProvider = "missing";
        o.Providers["f"] = new ProviderOptions { Type = "Foundry", ApiKey = "FOUNDRY-KEY-SECRET", Resource = "r", BaseUrl = "http://foundry/x", Model = "m" };
        var r = V(o);
        Assert.True(r.Failed);
        var text = string.Join("\n", r.Failures!);
        Assert.Contains("PrScan:Ado:CollectionUrl", text);
        Assert.Contains("PrScan:Ado:HookPassword", text);
        Assert.Contains("PrScan:DefaultProvider", text);
        Assert.Contains("PrScan:Providers:f:BaseUrl must be https", text);
        Assert.DoesNotContain("PAT-SECRET-VALUE", text);
        Assert.DoesNotContain("FOUNDRY-KEY-SECRET", text);
        Assert.DoesNotContain("0123456789abcdef", text);
        Assert.DoesNotContain("short", text.Replace("shorter", ""));
    }

    [Fact]
    public void Unknown_effort_is_rejected_and_xhigh_is_accepted()
    {
        var o = Good();
        o.Providers["p"].Effort = "xhigh";
        Assert.True(V(o).Succeeded);
        o.Providers["p"].Effort = "ultra";
        var r = V(o);
        Assert.True(r.Failed);
        Assert.Contains("PrScan:Providers:p:Effort", string.Join("\n", r.Failures!));
    }

    [Fact]
    public void Http_is_allowed_for_openai_only()
    {
        var o = Good();
        Assert.True(V(o).Succeeded);
        o.Providers["p"].Type = "Foundry"; o.Providers["p"].ApiKey = "k"; o.Providers["p"].Resource = "r";
        Assert.True(V(o).Failed);
    }
}

public class GitRulesTests
{
    [Theory]
    [InlineData("/etc/passwd")] [InlineData("../x")] [InlineData("a/../b")] [InlineData("a\\b")] [InlineData("-n")] [InlineData(":(top)x")]
    [InlineData("a\0b")] [InlineData("a\nb")] [InlineData("")]
    public void Bad_paths_are_rejected(string p) => Assert.NotNull(PathRules.Validate(p));

    [Theory]
    [InlineData("src/a.cs")] [InlineData("a b/c.txt")] [InlineData("dir/.hidden")]
    public void Good_paths_pass(string p) => Assert.Null(PathRules.Validate(p));

    [Theory]
    [InlineData("refs/heads/main", true)] [InlineData("main", false)] [InlineData("-x", false)] [InlineData("refs/heads/a b", false)]
    [InlineData("refs/heads/a..b", false)] [InlineData("refs/heads/x:y", false)]
    public void Ref_names(string r, bool ok) => Assert.Equal(ok, PathRules.IsSafeRef(r));

    [Fact]
    public void Auth_header_only_for_the_collection_origin()
    {
        const string col = "https://ado.example:8443/tfs/Default";
        Assert.NotNull(GitEnvironment.AuthHeader("https://ado.example:8443/tfs/Default/p/_git/r", col, "PAT"));
        Assert.Null(GitEnvironment.AuthHeader("https://other.example:8443/x", col, "PAT"));
        Assert.Null(GitEnvironment.AuthHeader("https://ado.example/x", col, "PAT"));
        Assert.Null(GitEnvironment.AuthHeader("http://ado.example:8443/x", col, "PAT"));
        Assert.Null(GitEnvironment.AuthHeader("/local/path", col, "PAT"));
    }

    [Fact]
    public void Environment_is_clean_and_hardened()
    {
        var dir = Path.Combine(Path.GetTempPath(), "env-" + Guid.NewGuid().ToString("N"));
        var env = GitEnvironment.Build(dir, "https://ado.example/tfs", "PAT", new GitRemote("https://ado.example/tfs/p/_git/r"));
        Assert.Equal("0", env["GIT_TERMINAL_PROMPT"]);
        Assert.Equal("1", env["GIT_LFS_SKIP_SMUDGE"]);
        Assert.StartsWith(dir, env["HOME"]);
        var cfg = Enumerable.Range(0, int.Parse(env["GIT_CONFIG_COUNT"])).ToDictionary(i => env[$"GIT_CONFIG_KEY_{i}"], i => env[$"GIT_CONFIG_VALUE_{i}"]);
        Assert.Equal("false", cfg["http.followRedirects"]);
        Assert.Equal("", cfg["credential.helper"]);
        Assert.Equal("never", cfg["protocol.allow"]);
        Assert.DoesNotContain("protocol.file.allow", cfg.Keys);
        Assert.Contains("http.https://ado.example/.extraHeader", cfg.Keys);
        Directory.Delete(dir, true);
    }

    [Fact]
    public void Production_resolver_builds_https_and_never_allows_files()
    {
        var r = new AdoGitRemoteResolver("https://ado.example/tfs/Default/").Resolve("my proj", "abc");
        Assert.Equal("https://ado.example/tfs/Default/my%20proj/_git/abc", r.Url);
        Assert.False(r.AllowFileProtocol);
    }
}
