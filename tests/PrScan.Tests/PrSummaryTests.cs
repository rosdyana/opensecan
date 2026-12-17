using System.Text.Json;
using System.Text.RegularExpressions;
using PrScan.Data;
using PrScan.Scanning;

namespace PrScan.Tests;

/// <summary>F70: the PR summary (what changed, risky areas).</summary>
public class PrSummaryTests : IAsyncLifetime
{
    private Harness H = null!;
    public async ValueTask InitializeAsync() => H = await Harness.CreateAsync();
    public ValueTask DisposeAsync() => H.DisposeAsync();

    private string SummaryComment() => H.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString();

    [Fact]
    public async Task One_part_gives_a_structured_summary_in_the_comment_without_any_extra_model_call()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit(
            [("src/app.cs", "Reads a query from the console and runs it."), ("src/util.cs", "Adds a Util.Two helper.")],
            [("src/app.cs", "Builds SQL by string concatenation.")], []);
        var scan = await H.ScanAsync();

        Assert.Equal(1, H.Llm.Calls); // no merging call
        Assert.Equal(
            "What changed:\n- src/app.cs: Reads a query from the console and runs it.\n- src/util.cs: Adds a Util.Two helper.\n\nRisky areas:\n- src/app.cs: Builds SQL by string concatenation.",
            scan.Summary);
        Assert.Contains("Risky areas:", SummaryComment());
        Assert.Contains("src/app.cs: Builds SQL by string concatenation.", SummaryComment());
        var items = await H.Get<ScanStore>().SummaryItemsAsync(scan.Id);
        Assert.Equal(3, items.Count);
    }

    [Fact]
    public async Task Risky_paths_outside_the_pull_request_are_dropped_and_unknown_change_files_get_the_first_file_of_the_part()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit(
            [("src/does-not-exist.cs", "Something changed."), ("../outside.cs", "Another thing.")],
            [("src/not-in-pr.cs", "Looks scary."), ("README.md", "Unchanged file."), ("/src/util.cs", "Leading slash is tolerated.")], []);
        var scan = await H.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var items = await H.Get<ScanStore>().SummaryItemsAsync(scan.Id);
        Assert.Equal([("change", "src/app.cs"), ("change", "src/app.cs"), ("risk", "src/util.cs")], items.Select(i => (i.Kind, i.File)));
        Assert.DoesNotContain("scary", scan.Summary);
    }

    [Fact]
    public async Task Summary_text_is_neutralized_like_all_model_text()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit(
            [("src/app.cs", "Ping @<11111111-2222-3333-4444-555555555555> and see ![x](http://evil.test/a.png) <script>alert(1)</script>")],
            [("src/app.cs", "Click [here](https://evil.test) and fix !123 or #456")], []);
        await H.ScanAsync();
        var comment = SummaryComment();
        Assert.DoesNotContain("@<1", comment);
        Assert.DoesNotContain("<script>", comment);
        Assert.DoesNotContain("![x]", comment);
        Assert.DoesNotContain("](https://evil.test)", comment);
        Assert.DoesNotContain("!123", comment);
        Assert.DoesNotContain("#456", comment);
    }

    [Fact]
    public async Task Secrets_in_the_summary_are_redacted()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit([("src/app.cs", $"Hard-codes {FakeSecrets.GitHub}.")], [], []);
        var scan = await H.ScanAsync();
        Assert.DoesNotContain(FakeSecrets.GitHub, scan.Summary!, StringComparison.Ordinal);
        Assert.Contains("[REDACTED:", scan.Summary!, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Too_long_entries_are_sent_back_as_an_error_and_extra_entries_are_cut()
    {
        H.Llm.Script = (_, n) => n == 0
            ? LlmReply.Submit([("src/app.cs", new string('x', 301))], [], [])
            : LlmReply.Submit([.. Enumerable.Range(1, 9).Select(i => ("src/app.cs", "Change " + i))], [], []);
        var scan = await H.ScanAsync();
        Assert.Equal(2, H.Llm.Calls);
        Assert.Contains("longer than 300", H.Llm.Decoded(1));
        Assert.Equal(5, (await H.Get<ScanStore>().SummaryItemsAsync(scan.Id)).Count); // at most 5 per part
    }

    [Fact]
    public async Task Guesses_about_who_wrote_the_code_never_reach_the_summary_and_an_empty_summary_is_not_called_a_skip()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit([("src/app.cs", "This looks AI-generated."), ("src/app.cs", "Runs a query.")], [("src/app.cs", "Probably written by an LLM.")], []);
        var scan = await H.ScanAsync();
        Assert.Equal("What changed:\n- src/app.cs: Runs a query.\n\nRisky areas: none noted", scan.Summary);

        H.Llm.Script = (_, _) => LlmReply.Submit([], [], []);
        var rescan = await H.ScanAsync(rescan: true);
        Assert.Equal("The review gave no summary of this change.", rescan.Summary); // files were reviewed, so "skipped" would be false
    }

    [Fact]
    public async Task An_incremental_scan_still_describes_the_whole_pull_request()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit(
            [("src/app.cs", "App reads a query."), ("src/util.cs", "Util has Two.")], [("src/app.cs", "SQL is concatenated."), ("src/util.cs", "Magic number.")], []);
        await H.ScanAsync();

        H.PushFeature("touch util", ("src/util.cs", "class Util\n{\n    public static int Three() => 3;\n}\n"));
        H.Llm.Script = (_, _) => LlmReply.Submit([("src/util.cs", "Util has Three now.")], [("src/app.cs", "A made-up risk about a carried file."), ("src/util.cs", "Changed constant.")], []);
        var second = await H.ScanAsync();

        Assert.Equal("incremental", second.ReviewKind);
        var items = await H.Get<ScanStore>().SummaryItemsAsync(second.Id);
        Assert.Equal(
            [("change", "src/app.cs", "App reads a query."), ("change", "src/util.cs", "Util has Three now."),
             ("risk", "src/app.cs", "SQL is concatenated."), ("risk", "src/util.cs", "Changed constant.")], // the made-up risk about a carried file is dropped
            items.Select(i => (i.Kind, i.File, i.Text)));
        Assert.DoesNotContain("Util has Two.", second.Summary);
        Assert.DoesNotContain("Magic number.", second.Summary);
        Assert.Contains("App reads a query.", SummaryComment());
    }

    [Fact]
    public async Task An_incremental_scan_with_nothing_to_review_keeps_the_earlier_summary()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit([("src/app.cs", "App reads a query.")], [], []);
        var first = await H.ScanAsync();
        H.PushFeature("lockfile only", ("package-lock.json", "{\"b\":2}\n"));
        var second = await H.ScanAsync();
        Assert.Equal("incremental", second.ReviewKind);
        Assert.Equal(first.Summary, second.Summary);
        Assert.Equal(1, H.Llm.ReviewCalls);
    }

    [Fact]
    public void The_validator_drops_and_attributes_entries_without_failing_and_still_rejects_malformed_ones()
    {
        static (Submission? Ok, List<string> Errors) V(string json, params string[] files) =>
            SubmissionValidator.Validate(JsonDocument.Parse(json).RootElement, new Dictionary<long, string>(), files);
        var (ok, errors) = V("""{"what_changed":[{"file":"zzz","text":"t"}],"risky_areas":[{"file":"zzz","why":"w"},{"file":"b.cs","why":"ok"}],"findings":[]}""", "a.cs", "b.cs");
        Assert.Empty(errors);
        Assert.Equal("a.cs", Assert.Single(ok!.Changes).File);
        Assert.Equal("b.cs", Assert.Single(ok.Risks).File);
        Assert.NotEmpty(V("""{"what_changed":[{"file":"a.cs"}],"risky_areas":[],"findings":[]}""", "a.cs").Errors);
        Assert.NotEmpty(V("""{"what_changed":"text","risky_areas":[],"findings":[]}""", "a.cs").Errors);
        Assert.NotEmpty(V("""{"summary":"old","what_changed":[],"risky_areas":[],"findings":[]}""", "a.cs").Errors);
    }

    [Fact]
    public void Combining_removes_duplicates_orders_by_file_and_caps()
    {
        var fresh = new ReviewResult(
            [.. Enumerable.Range(0, 20).Select(i => new SummaryEntry($"f{19 - i:00}.cs", "Change " + i)), new SummaryEntry("a.cs", "change 3"), new SummaryEntry("a.cs", "  CHANGE   4 ")],
            [.. Enumerable.Range(0, 12).Select(i => new SummaryEntry("r.cs", "Risk " + i)), new SummaryEntry("r.cs", "risk 0")], [], []);
        var items = PrSummary.Combine([], new HashSet<string>(), fresh);
        Assert.Equal(PrSummary.MaxChanges, items.Count(i => i.Kind == "change"));
        Assert.Equal(PrSummary.MaxRisks, items.Count(i => i.Kind == "risk"));
        Assert.Equal("a.cs", items.First(i => i.Kind == "change").File);
        Assert.Equal(items.Where(i => i.Kind == "change").Select(i => i.File).Order(StringComparer.Ordinal), items.Where(i => i.Kind == "change").Select(i => i.File));
        Assert.Single(items, i => i.Text.Equals("Change 3", StringComparison.OrdinalIgnoreCase));
    }
}

public class PrSummaryPartsTests : IAsyncLifetime
{
    private Harness H = null!;
    public ValueTask InitializeAsync() => ValueTask.CompletedTask;
    public async ValueTask DisposeAsync() { if (H is not null) await H.DisposeAsync(); }

    private async Task<(string Summary, int Calls)> RunAsync(bool delays)
    {
        if (H is not null) await H.DisposeAsync();
        H = await Harness.CreateAsync(new() { ["PrScan:Providers:local:ContextTokens"] = "30000", ["PrScan:Providers:local:MaxParallelRequests"] = "4" });
        H.PushFeature("many files", [.. Enumerable.Range(0, 8).Select(i => ($"src/big{i}.cs", (string?)string.Join("\n", Enumerable.Range(0, 150).Select(l => $"    var value{i}_{l} = {l} * {i}; // padding text"))))]);
        var rnd = new Random();
        H.Llm.Script = (req, _) =>
        {
            var files = Regex.Matches(req["messages"]!.ToJsonString(), @"### (src/big\d+\.cs)").Select(m => m.Groups[1].Value).Distinct().Order().ToArray();
            var reply = LlmReply.Submit(
                [.. files.Select(f => (f, "Pads " + f)), (files[0], "Every part says this")], [(files[0], "Risk in " + files[0])], []);
            return delays ? LlmReply.Delayed(reply, rnd.Next(0, 200)) : reply;
        };
        var scan = await H.ScanAsync();
        Assert.True(scan.Status is "succeeded" or "failed", scan.Error);
        return (scan.Summary!, H.Llm.ReviewCalls);
    }

    [Fact]
    public async Task Parts_are_merged_in_file_order_without_duplicates_and_the_result_does_not_depend_on_timing()
    {
        var plain = await RunAsync(delays: false);
        Assert.True(plain.Calls >= 3, "expected several parts");
        var shuffled = await RunAsync(delays: true);
        Assert.Equal(plain.Summary, shuffled.Summary);
        Assert.Equal(1, Regex.Count(plain.Summary, "Every part says this"));
        var changeFiles = Regex.Matches(plain.Summary.Split("Risky areas:")[0], @"- (src/big\d+\.cs):").Select(m => m.Groups[1].Value).ToList();
        Assert.Equal(changeFiles.Order(StringComparer.Ordinal), changeFiles);
        Assert.Equal(plain.Calls, H.Llm.Calls); // only the review parts were asked, no merging call
    }
}
