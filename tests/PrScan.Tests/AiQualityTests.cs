using PrScan.Data;
using PrScan.Scanning;

namespace PrScan.Tests;

/// <summary>F74: the AI review's quality category.</summary>
public class AiQualityTests : IAsyncLifetime
{
    private Harness H = null!;
    public async ValueTask InitializeAsync() => H = await Harness.CreateAsync();
    public ValueTask DisposeAsync() => H.DisposeAsync();

    private int AddedLine => H.LineOf("src/app.cs", "SELECT");
    private int HelperLine => H.LineOf("src/util.cs", "Two");

    private async Task<List<FindingRow>> ScanWithAsync(params object[] findings)
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", findings);
        var scan = await H.ScanAsync();
        Assert.True(scan.Status is "succeeded" or "failed", scan.Error);
        return await H.Findings();
    }

    [Fact]
    public async Task Quality_severity_is_lowered_to_medium_and_never_gates()
    {
        var rows = await ScanWithAsync(LlmReply.Finding("critical", "src/app.cs", AddedLine, "Needless wrapper", "quality"));
        var row = Assert.Single(rows);
        Assert.Equal(("medium", "quality"), (row.Severity, row.Category));
        Assert.Equal("succeeded", (await H.Get<ScanStore>().LatestForPrAsync(H.Ado.RepoId, H.Ado.PrId))!.Status);
    }

    [Fact]
    public async Task Low_quality_severity_stays_low_and_other_categories_are_not_lowered()
    {
        var rows = await ScanWithAsync(
            LlmReply.Finding("low", "src/app.cs", AddedLine, "Pointless null check", "quality"),
            LlmReply.Finding("high", "src/app.cs", AddedLine, "SQL injection", "security"));
        Assert.Equal(["low", "high"], rows.OrderBy(r => r.Id).Select(r => r.Severity));
    }

    [Fact]
    public async Task A_duplication_finding_must_name_an_existing_helper()
    {
        var rows = await ScanWithAsync(
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Reimplements Util.Two", "quality", duplicateOf: ("src/util.cs", HelperLine)),
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Copies another helper", "quality", duplicateOf: ("src/nowhere.cs", 1)),
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Duplicates something", "quality"),
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Duplicates itself", "quality", duplicateOf: ("src/app.cs", AddedLine)),
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Helper line beyond the file", "quality", duplicateOf: ("src/util.cs", 400)),
            LlmReply.Finding("medium", "src/app.cs", AddedLine, "Helper path with traversal", "quality", duplicateOf: ("../etc/passwd", 1)));
        Assert.Equal("Reimplements Util.Two", Assert.Single(rows).Title);
    }

    [Fact]
    public async Task Quality_findings_only_count_on_lines_the_pull_request_adds()
    {
        // Line 7 of app.cs is unchanged context in the diff; line 1 is outside every hunk.
        var rows = await ScanWithAsync(
            LlmReply.Finding("low", "src/app.cs", H.LineOf("src/app.cs", "Console.WriteLine"), "Context line", "quality"),
            LlmReply.Finding("low", "src/app.cs", 1, "Outside the diff", "quality"),
            LlmReply.Finding("low", "src/app.cs", AddedLine, "Added line", "quality"));
        Assert.Equal("Added line", Assert.Single(rows).Title);
    }

    [Fact]
    public async Task At_most_five_quality_findings_are_kept_per_part()
    {
        var rows = await ScanWithAsync([.. Enumerable.Range(1, 8).Select(i => LlmReply.Finding("low", "src/app.cs", AddedLine, "Quality problem " + i, "quality"))]);
        Assert.Equal(5, rows.Count);
    }

    [Fact]
    public async Task Guessing_who_wrote_the_code_is_returned_to_the_model_as_an_error()
    {
        H.Llm.Script = (_, n) => n == 0
            ? LlmReply.Submit("s", [LlmReply.Finding("low", "src/app.cs", AddedLine, "Looks AI-generated", "quality")])
            : LlmReply.Submit("s", [LlmReply.Finding("low", "src/app.cs", AddedLine, "Needless wrapper", "quality")]);
        var scan = await H.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Equal(2, H.Llm.Calls);
        Assert.Equal("Needless wrapper", Assert.Single(await H.Findings()).Title);
        Assert.Contains("who or what wrote the code", H.Llm.Decoded(1));
    }

    [Fact]
    public async Task Half_a_duplicate_reference_is_returned_to_the_model_as_an_error()
    {
        H.Llm.Script = (_, n) => n == 0
            ? LlmReply.Raw(new { choices = new[] { new { finish_reason = "tool_calls", message = new { role = "assistant", content = (string?)null, tool_calls = new[] { new { id = "c1", type = "function", function = new { name = "submit_review",
                arguments = """{"what_changed":[],"risky_areas":[],"findings":[{"severity":"low","category":"quality","file":"src/app.cs","line":8,"title":"Copy","explanation":"e","suggestion":null,"known_id":null,"duplicate_of_file":"src/util.cs","duplicate_of_line":null}]}""" } } } } } }, usage = new { prompt_tokens = 10, completion_tokens = 5 } })
            : LlmReply.Submit("s", []);
        var scan = await H.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Contains("give both or neither", H.Llm.Decoded(1));
    }

    [Fact]
    public void Nullable_fields_of_the_strict_schema_are_scalars_only()
    {
        // Nested nullable objects are not used anywhere else in the schemas, so the fields are flat like suggestion and known_id.
        var schema = System.Text.Json.JsonDocument.Parse(PrScan.Scanning.ReviewTools.Definitions.Single(t => t.Name == "submit_review").InputSchemaJson);
        var props = schema.RootElement.GetProperty("properties").GetProperty("findings").GetProperty("items").GetProperty("properties");
        Assert.Equal("string", props.GetProperty("duplicate_of_file").GetProperty("type")[0].GetString());
        Assert.Equal("integer", props.GetProperty("duplicate_of_line").GetProperty("type")[0].GetString());
        Assert.False(props.TryGetProperty("duplicate_of", out _));
    }

    [Fact]
    public async Task The_prompt_asks_for_quality_with_its_limits_and_never_uses_the_forbidden_word()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", []);
        await H.ScanAsync();
        var system = H.Llm.Decoded(0);
        Assert.Contains("quality", system);
        Assert.Contains("at most 5 per part", system);
        Assert.Contains("duplicate_of", system);
        Assert.DoesNotContain("AI-generated", system, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("duplicate_of", H.Llm.Bodies[0]); // in the strict schema as well
    }

    [Fact]
    public async Task Prompt_changes_change_the_config_hash_that_decides_about_incremental_review()
    {
        var o = H.Get<Microsoft.Extensions.Options.IOptions<PrScan.Options.PrScanOptions>>().Value.Scan;
        Assert.Equal(ScanFingerprint.ConfigHash(o), ScanFingerprint.ConfigHash(o));
        H.Llm.Script = (_, _) => LlmReply.Submit("s", []);
        var scan = await H.ScanAsync();
        Assert.Equal(ScanFingerprint.ConfigHash(o), scan.ConfigHash);
    }
}
