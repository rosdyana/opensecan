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
    private static (Submission? Ok, List<string> Errors) V(string json, params (long Id, string File)[] known) =>
        SubmissionValidator.Validate(JsonDocument.Parse(json).RootElement, known.ToDictionary(k => k.Id, k => k.File));

    private static (Dictionary<long, CheckVerdict>? Ok, List<string> Errors) C(string json, params long[] asked) =>
        CheckValidator.Validate(JsonDocument.Parse(json).RootElement, asked.ToHashSet());

    private const string Good = """{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null,"known_id":null}""";

    [Fact]
    public void Accepts_a_valid_submission()
    {
        var (ok, errors) = V($$"""{"what_changed":[],"risky_areas":[],"findings":[{{Good}}]}""");
        Assert.Empty(errors);
        Assert.Single(ok!.Findings);
    }

    [Theory]
    [InlineData("""{"severity":"urgent","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null,"known_id":null}""")]
    [InlineData("""{"severity":"high","category":"style","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null,"known_id":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":0,"title":"t","explanation":"e","suggestion":null,"known_id":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":"3","title":"t","explanation":"e","suggestion":null,"known_id":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"","explanation":"e","suggestion":null,"known_id":null}""")]
    [InlineData("""{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null,"known_id":null,"extra":1}""")]
    public void Rejects_malformed_findings(string finding)
    {
        var (ok, errors) = V($$"""{"what_changed":[],"risky_areas":[],"findings":[{{finding}}]}""");
        Assert.Null(ok);
        Assert.NotEmpty(errors);
    }

    [Fact]
    public void Enforces_length_limits_and_known_ids()
    {
        var longTitle = new string('t', 121);
        Assert.NotEmpty(V($$"""{"what_changed":[],"risky_areas":[],"findings":[{"severity":"low","category":"bug","file":"a","line":1,"title":"{{longTitle}}","explanation":"e","suggestion":null,"known_id":null}]}""").Errors);
        var longBody = new string('b', 4001);
        Assert.NotEmpty(V($$"""{"what_changed":[],"risky_areas":[],"findings":[{"severity":"low","category":"bug","file":"a","line":1,"title":"t","explanation":"{{longBody}}","suggestion":null,"known_id":null}]}""").Errors);
        Assert.NotEmpty(V("""{"what_changed":[],"risky_areas":[]}""").Errors);
        Assert.NotEmpty(V("""{"what_changed":[],"risky_areas":[],"findings":[],"previous":[]}""").Errors); // the old field is gone
    }

    private static string WithKnown(string id, string file = "a.cs") =>
        $$"""{"what_changed":[],"risky_areas":[],"findings":[{"severity":"high","category":"bug","file":"{{file}}","line":3,"title":"t","explanation":"e","suggestion":null,"known_id":{{id}}}]}""";

    [Fact]
    public void Known_id_must_be_listed_in_the_part_and_belong_to_the_same_file()
    {
        var (ok, errors) = V(WithKnown("7"), (7, "a.cs"));
        Assert.Empty(errors);
        Assert.Equal(7, ok!.Findings[0].KnownId);
        Assert.Null(V(WithKnown("null")).Ok!.Findings[0].KnownId);
        Assert.NotEmpty(V(WithKnown("8"), (7, "a.cs")).Errors);              // an id that was never listed
        Assert.NotEmpty(V(WithKnown("7", "b.cs"), (7, "a.cs")).Errors);     // an id of another file
        Assert.NotEmpty(V(WithKnown("7")).Errors);                           // nothing was listed
        Assert.NotEmpty(V(WithKnown("\"7\""), (7, "a.cs")).Errors);        // not an integer
        Assert.NotEmpty(V("""{"what_changed":[],"risky_areas":[],"findings":[{"severity":"high","category":"bug","file":"a.cs","line":3,"title":"t","explanation":"e","suggestion":null}]}""").Errors); // required
    }

    [Fact]
    public void Check_answers_are_strict_about_ids_verdicts_and_reasons()
    {
        var (ok, errors) = C("""{"results":[{"id":1,"verdict":"fixed","reason":"Guarded in the caller."},{"id":2,"verdict":"unsure","reason":"Cannot tell."}]}""", 1, 2, 3);
        Assert.Empty(errors);
        Assert.Equal(2, ok!.Count); // id 3 has no answer: allowed, that finding stays open
        Assert.Equal("fixed", ok[1].Verdict);
        Assert.NotEmpty(C("""{"results":[{"id":9,"verdict":"fixed","reason":"r"}]}""", 1).Errors); // not asked
        Assert.NotEmpty(C("""{"results":[{"id":1,"verdict":"maybe","reason":"r"}]}""", 1).Errors);
        Assert.NotEmpty(C("""{"results":[{"id":1,"verdict":"fixed","reason":""}]}""", 1).Errors);
        Assert.NotEmpty(C("""{"results":[{"id":1,"verdict":"fixed","reason":"r"},{"id":1,"verdict":"present","reason":"r"}]}""", 1).Errors);
        Assert.NotEmpty(C($$"""{"results":[{"id":1,"verdict":"fixed","reason":"{{new string('r', 501)}}"}]}""", 1).Errors);
        Assert.NotEmpty(C("""{"results":[{"id":1,"verdict":"fixed","reason":"r","extra":1}]}""", 1).Errors);
        Assert.NotEmpty(C("""{"answers":[]}""", 1).Errors);
    }
}

public class AnchoringAndMatchingTests
{
    private static DiffFile File() => new("a.cs", false, false, false,
        [new Hunk(10, 3, 10, 4, [new DiffLine(' ', 10, "int  x = 1;"), new DiffLine('+', 11, "var q = Run( y );"), new DiffLine('+', 12, "return;"), new DiffLine(' ', 13, "}")])]);

    private static RawFinding R(int line, string title = "t", string file = "a.cs", string cat = "bug", string sev = "high", long? known = null) =>
        new(sev, cat, file, line, title, "body", null, known);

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

    private static DiffView View(params string[] skipped) =>
        new(new HashSet<string>(["a.cs", "b.cs", .. skipped]), new HashSet<string>(skipped));

    private static FindingRow Row(long id, string fp, string file = "a.cs", string lineText = "var q = Run( y );", string state = "open", long lastScan = 1,
        bool waived = false, string lastSeen = "c0", bool anchored = true, string threadStatus = "active", bool reactivated = false) =>
        new(id, "r", 1, fp, "high", "bug", file, 11, lineText, "t", "b", null, anchored, state, 1, lastScan, 100 + id, 500 + id, threadStatus, waived, null, reactivated, null, lastSeen);

    private static Dictionary<long, CheckVerdict> Says(long id, string verdict, string reason = "because") => new() { [id] = new CheckVerdict(verdict, reason) };
    private static readonly HashSet<long> None = [];
    private static HashSet<long> Changed(params long[] ids) => [.. ids];
    private static readonly Dictionary<long, CheckVerdict> NoVerdicts = [];

    private static List<FindingRow> Run(FindingRow[] earlier, IReadOnlyList<AnchoredFinding> found, IReadOnlyDictionary<long, CheckVerdict> verdicts, HashSet<long> changed, DiffView view, string commit = "c1") =>
        Reconciler.Reconcile(2, "r", 1, commit, earlier, found, verdicts, changed, view);

    [Fact]
    public void An_open_row_is_matched_only_through_known_id_and_updated_in_place()
    {
        var found = Anchoring.Anchor([R(11, "reworded", known: 7)], [File()]);
        var rows = Run([Row(7, "old-fp")], found, NoVerdicts, None, View());
        var r = Assert.Single(rows);
        Assert.Equal((7L, "old-fp", "reworded", "c1"), (r.Id, r.Fingerprint, r.Title, r.LastSeenCommit)); // keeps its fingerprint and thread
        Assert.Equal(107, r.ThreadId);
    }

    [Fact]
    public void A_new_critical_on_the_line_of_a_waived_finding_is_a_new_row_that_is_not_waived()
    {
        var waived = Row(7, "fp-w", waived: true, threadStatus: "wontFix") with { Severity = "low", Title = "old low problem" };
        var found = Anchoring.Anchor([R(11, "A different, critical problem", sev: "critical")], [File()]);
        var rows = Run([waived], found, NoVerdicts, None, View());
        Assert.Equal(2, rows.Count);
        var fresh = rows.Single(x => x.Id == 0);
        var old = rows.Single(x => x.Id == 7);
        Assert.True(!fresh.Waived && fresh.Severity == "critical" && fresh.ThreadId is null);
        Assert.True(old.Waived);
        Assert.Equal("old low problem", old.Title);
        Assert.True(Gate.Fails(rows, "high", false));
    }

    [Fact]
    public void Naming_a_waived_id_cannot_hide_a_worse_finding_in_its_file()
    {
        var waived = Row(7, "fp-w", waived: true, threadStatus: "wontFix") with { Severity = "low", Title = "old low problem" };
        var found = Anchoring.Anchor([R(11, "SQL injection", sev: "critical", known: 7)], [File()]);
        var rows = Run([waived], found, NoVerdicts, None, View());
        Assert.Equal(2, rows.Count);
        Assert.Contains(rows, x => x.Id == 0 && !x.Waived && x.Severity == "critical");
        Assert.True(Gate.Fails(rows, "high", false));
    }

    [Fact]
    public void Naming_a_known_id_never_lowers_its_severity()
    {
        var open = Row(7, "fp-o") with { Severity = "critical" };
        var found = Anchoring.Anchor([R(11, "same thing, minor", sev: "low", known: 7)], [File()]);
        var r = Assert.Single(Run([open], found, NoVerdicts, None, View()));
        Assert.Equal("critical", r.Severity);
        Assert.Equal("same thing, minor", r.Title);
    }

    [Fact]
    public void A_new_finding_on_the_line_of_an_open_one_leaves_both_open_with_distinct_fingerprints()
    {
        var found = Anchoring.Anchor([R(11, "another problem")], [File()]);
        var open = Row(1, found[0].Fingerprint); // same fingerprint on purpose: it must still not match
        var rows = Run([open], found, NoVerdicts, None, View());
        Assert.Equal(2, rows.Count);
        Assert.All(rows, x => Assert.Equal("open", x.State));
        Assert.NotEqual(rows[0].Fingerprint, rows[1].Fingerprint);
        Assert.Contains(rows, x => x.Id == 0);
        Assert.Contains(rows, x => x.Id == 1 && x.Fingerprint == found[0].Fingerprint);
    }

    [Fact]
    public void A_waived_row_matched_through_known_id_keeps_its_text_severity_and_category()
    {
        var waived = Row(7, "fp-w", waived: true, threadStatus: "byDesign") with { Severity = "low", Category = "maintainability", Title = "original", Body = "original body" };
        var found = Anchoring.Anchor([R(11, "attacker words", sev: "low", cat: "security", known: 7)], [File()]); // worse: see the next tests
        var r = Assert.Single(Run([waived], found, NoVerdicts, None, View()));
        Assert.Equal((true, "low", "maintainability", "original", "original body"), (r.Waived, r.Severity, r.Category, r.Title, r.Body));
        Assert.Equal("c1", r.LastSeenCommit);
    }

    [Fact]
    public void Two_findings_with_the_same_known_id_first_updates_the_rest_are_new_rows()
    {
        var found = Anchoring.Anchor([R(11, "first", known: 7), R(12, "second", known: 7)], [File()]);
        var rows = Run([Row(7, "old-fp")], found, NoVerdicts, None, View());
        Assert.Equal(2, rows.Count);
        Assert.Equal((7L, "first"), (rows[0].Id, rows[0].Title));
        Assert.Equal((0L, "second"), (rows[1].Id, rows[1].Title));
    }

    [Fact]
    public void A_fixed_row_comes_back_by_exact_fingerprint_only_and_never_when_waived()
    {
        var found = Anchoring.Anchor([R(11)], [File()]);
        var fp = found[0].Fingerprint;
        var back = Assert.Single(Run([Row(3, fp, state: "fixed")], found, NoVerdicts, None, View()));
        Assert.Equal((3L, "open"), (back.Id, back.State));
        // Same line text but another fingerprint (another category): not revived through the line-text fallback.
        var other = Run([Row(3, "some-other-fp", state: "fixed")], found, NoVerdicts, None, View());
        var onlyNew = Assert.Single(other); // the fixed row is untouched (not part of the output); the finding is a new row
        Assert.Equal(0, onlyNew.Id);
        // Fixed and waived: never revived as waived.
        var waivedFixed = Run([Row(4, fp, state: "fixed", waived: true)], found, NoVerdicts, None, View());
        var fresh = Assert.Single(waivedFixed);
        Assert.False(fresh.Waived);
        Assert.Equal(0, fresh.Id);
        Assert.NotEqual(fp, fresh.Fingerprint); // unique among all rows, so it cannot adopt the old thread
    }

    [Fact]
    public void A_bot_fixed_finding_that_returns_does_not_use_up_the_reopen_meant_for_a_person()
    {
        var found = Anchoring.Anchor([R(11)], [File()]);
        var fp = found[0].Fingerprint;
        // We fixed it (thread status fixed), it returns: reopened as "returned", the person's reopen stays available.
        var back = Assert.Single(Run([Row(3, fp, state: "fixed", threadStatus: "fixed")], found, NoVerdicts, None, View()));
        Assert.Equal(("returned", false), (back.ReopenKind, back.Reactivated));
        // Later a person resolves the thread and the check says still present: one more reopen happens.
        var resolved = back with { ThreadStatus = "closed", ReopenCommit = "c1" };
        var again = Run([resolved], [], Says(3, "present", "still there"), Changed(3), View(), commit: "c2")[0];
        Assert.Equal(("resolved", true, "c2"), (again.ReopenKind, again.Reactivated, again.ReopenCommit));
        // And that one happens only once.
        var third = Run([again with { ThreadStatus = "closed" }], [], Says(3, "present"), Changed(3), View(), commit: "c3")[0];
        Assert.Equal("c2", third.ReopenCommit);
    }

    [Fact]
    public void Unchecked_unsure_and_missing_answers_leave_a_finding_open_and_untouched()
    {
        var e = Row(1, "fp1", lineText: "return;", lastSeen: "c0");
        foreach (var verdicts in new[] { NoVerdicts, Says(1, "unsure") })
        {
            var r = Assert.Single(Run([e], [], verdicts, Changed(1), View()));
            Assert.Equal(("open", "c0"), (r.State, r.LastSeenCommit)); // last_seen is not moved by silence
        }
    }

    [Fact]
    public void Fixed_is_accepted_only_when_the_pr_changed_since_the_finding_was_last_seen()
    {
        var e = Row(1, "fp1", lineText: "return;");
        Assert.Equal("open", Run([e], [], Says(1, "fixed"), None, View())[0].State);
        var fixedRow = Run([e], [], Says(1, "fixed", "guarded in the caller"), Changed(1), View())[0];
        Assert.Equal("fixed", fixedRow.State);
        Assert.Equal(("c1", "guarded in the caller"), (fixedRow.FixedCommit, fixedRow.Reason));
    }

    [Fact]
    public void A_line_that_disappeared_does_not_close_a_finding_by_itself()
    {
        var edited = Row(1, "fp1", lineText: "this line no longer exists");
        Assert.Equal("open", Run([edited], [], NoVerdicts, Changed(1), View())[0].State);
        Assert.Equal("open", Run([edited], [], Says(1, "present"), Changed(1), View())[0].State);
    }

    [Fact]
    public void A_finding_is_fixed_when_its_whole_file_left_the_pr_unless_it_was_never_anchored()
    {
        var anchored = Row(1, "fp1", file: "removed.cs");
        Assert.Equal("fixed", Run([anchored], [], NoVerdicts, None, View())[0].State);
        var loose = Row(2, "fp2", file: "README.md", lineText: "", anchored: false);
        Assert.Equal("open", Run([loose], [], NoVerdicts, Changed(2), View())[0].State);
        Assert.Equal("fixed", Run([loose], [], Says(2, "fixed"), Changed(2), View())[0].State);
        Assert.Equal("open", Run([loose], [], Says(2, "fixed"), None, View())[0].State);
    }

    [Fact]
    public void A_present_answer_moves_last_seen_and_a_finding_in_a_skipped_file_is_never_judged()
    {
        var e = Row(1, "fp1", lastSeen: "c0");
        var r = Run([e], [], Says(1, "present", "still unchecked"), Changed(1), View())[0];
        Assert.Equal(("open", "c1"), (r.State, r.LastSeenCommit));
        var lockFinding = Row(2, "fp2", file: "package-lock.json");
        Assert.Equal("open", Run([lockFinding], [], Says(2, "fixed"), Changed(2), View("package-lock.json"))[0].State);
    }

    [Fact]
    public void A_resolved_thread_with_the_problem_verified_present_is_reopened_once()
    {
        var closed = Row(1, "fp1", threadStatus: "closed");
        var r = Run([closed], [], Says(1, "present", "the check is still missing"), Changed(1), View())[0];
        Assert.True(r.Reactivated);
        Assert.Equal(("c1", "the check is still missing"), (r.ReopenCommit, r.Reason));
        // Not verified (unsure) or already reopened once: left alone.
        Assert.False(Run([closed], [], Says(1, "unsure"), Changed(1), View())[0].Reactivated);
        var again = Run([closed with { Reactivated = true, ReopenCommit = "c0" }], [], Says(1, "present"), Changed(1), View())[0];
        Assert.Equal("c0", again.ReopenCommit);
        // A person's waiver is never reopened.
        Assert.False(Run([Row(2, "fp2", threadStatus: "wontFix", waived: true)], [], Says(2, "present"), Changed(2), View())[0].Reactivated);
        // Reported again by the review counts as verified too.
        var found = Anchoring.Anchor([R(11, known: 1)], [File()]);
        Assert.True(Run([closed], found, NoVerdicts, None, View())[0].Reactivated);
    }

    [Fact]
    public void Gate_counts_open_unwaived_findings_at_or_above_the_threshold()
    {
        FindingRow F(string sev, string state = "open", bool waived = false, bool anchored = true) =>
            Row(1, "x") with { Severity = sev, State = state, Waived = waived, Anchored = anchored };
        Assert.False(Gate.Fails([F("medium")], "high", false));
        Assert.True(Gate.Fails([F("high")], "high", false));
        Assert.True(Gate.Fails([F("critical", anchored: false)], "high", false));
        Assert.False(Gate.Fails([F("critical", waived: true)], "high", false));
        Assert.False(Gate.Fails([F("critical", state: "fixed")], "high", false));
        Assert.True(Gate.Fails([F("low")], "low", false));
        // F75: a quality finding fails a PR only when the repository opted in, whatever its severity or source
        Assert.False(Gate.Fails([F("high") with { Category = "quality" }], "high", false));
        Assert.True(Gate.Fails([F("high") with { Category = "quality" }], "high", true));
        Assert.False(Gate.Fails([F("high") with { Category = "security", Existing = true }], "high", true));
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

    [Theory]
    [InlineData("\\`<img src=x onerror=alert(1)>` [click](http://evil/a)")]
    [InlineData("``<img src=x onerror=alert(1)>` [click](http://evil/a)")]
    public void A_backtick_that_markdown_does_not_open_a_span_with_is_not_code(string input)
    {
        var o = MarkdownSanitizer.Neutralize(input);
        Assert.DoesNotContain("<img", o);
        Assert.DoesNotContain("](", o);
    }

    [Fact]
    public void A_fence_whose_info_string_has_a_backtick_is_not_code_and_www_links_are_put_in_code()
    {
        var o = MarkdownSanitizer.Neutralize("```a`\n[x](https://evil) <img src=x>\n```\nsee www.evil.example/p");
        Assert.DoesNotContain("<img", o);
        Assert.DoesNotContain("](", o);
        Assert.Contains("`www.evil.example/p`", o);
    }

    [Fact]
    public void A_url_after_a_lone_backtick_is_still_put_in_code()
    {
        var o = MarkdownSanitizer.Neutralize("see `https://evil.example/login now");
        Assert.Contains("&#96;`https://evil.example/login`", o);
    }

    [Theory]
    [InlineData("deploy_creds", true)]
    [InlineData("x.cfg2", true)]
    [InlineData("logo.png", false)]
    [InlineData("lib/App.DLL", false)]
    public void A_binary_file_of_no_known_binary_type_is_listed_as_not_checked(string path, bool listed)
    {
        var f = new PrScan.Scanners.LoadedFile(path, PrScan.Scanners.LoadStatus.Binary, "binary file", [], null, 0);
        Assert.Equal(listed, f.NotScannedReason is not null);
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
        Providers = { ["p"] = new ProviderOptions { Type = "OpenAI", BaseUrl = "https://strata.internal/v1", Model = "m" } },
    };

    private static ValidateOptionsResult V(PrScanOptions o) => new PrScanOptionsValidator().Validate(null, o);

    [Fact] public void Good_settings_pass() => Assert.True(V(Good()).Succeeded);

    [Theory]
    [InlineData("http://strata.internal/v1", false, false)]
    [InlineData("http://strata.internal/v1", true, true)]
    [InlineData("http://localhost:8080/v1", false, true)]
    [InlineData("http://127.0.0.1:8080/v1", false, true)]
    [InlineData("http://[::1]:8080/v1", false, true)]
    [InlineData("https://strata.internal/v1", false, true)]
    [InlineData("https://user:pass@strata.internal/v1", false, false)]
    [InlineData("http://user:pass@localhost/v1", false, false)]
    public void OpenAi_provider_url_must_be_https_unless_loopback_or_explicitly_allowed_and_carry_no_credentials(string url, bool allow, bool ok)
    {
        var o = Good();
        o.Providers["p"].BaseUrl = url;
        o.Providers["p"].AllowInsecureHttp = allow;
        var r = V(o);
        Assert.Equal(ok, r.Succeeded);
        if (!ok) Assert.DoesNotContain("pass@", r.FailureMessage);
    }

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
        o.Providers["p"].BaseUrl = "http://strata.internal/v1"; o.Providers["p"].AllowInsecureHttp = true;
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
