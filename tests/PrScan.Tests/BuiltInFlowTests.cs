using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using PrScan.Data;
using PrScan.Scanners;
using PrScan.Scanning;

namespace PrScan.Tests;

/// <summary>A scanner for the tests that fails, hangs, or hangs without looking at the cancellation token.</summary>
public sealed class BoomScanner(string mode) : IScanner
{
    public string Id => "boom";
    public string Label => "boom";

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        switch (mode)
        {
            case "throw": throw new InvalidOperationException("LEAK-" + FakeSecrets.GitHub);
            case "hang": await Task.Delay(Timeout.Infinite, ct); break;
            default: await Task.Delay(Timeout.Infinite, CancellationToken.None); break; // ignores the token
        }
        return new ScannerResult([], new HashSet<string>(), []);
    }
}

public sealed class BuiltInFlowTests
{
    private static readonly string[] AllScanners = ["code", "config", "secrets", "size"];

    /// <summary>The dependency and quality scanners have their own test classes; the older flows keep them off so their expectations stay exact.</summary>
    internal static readonly string[] NewOff = ["dependencies", "quality"];

    private static string App(int n) => $"using System;\n\nclass App\n{{\n    static void Main()\n    {{\n        Console.WriteLine(\"hi {n}\");\n    }}\n}}\n";

    /// <summary>A PR whose app.cs is harmless; baseFiles are in both branches, featureFiles are what the PR adds or changes.</summary>
    private static async Task<Harness> NewAsync(Dictionary<string, string?>? cfg = null, (string, string)[]? baseFiles = null, (string, string)[]? featureFiles = null,
        Action<IServiceCollection>? configure = null, bool builtInOnly = false, string[]? disabled = null, string[]? enable = null)
    {
        var h = await Harness.CreateAsync(cfg, standardRepo: false, configure: configure, builtIn: true);
        h.MainSha = h.Git.Commit("base", [("src/app.cs", App(1)), ("README.md", "# readme\n"), .. (baseFiles ?? []).Select(f => (f.Item1, (string?)f.Item2))]);
        h.Git.Run("checkout", "-q", "-b", "feature");
        h.FeatureSha = h.Git.Commit("feature", [("src/app.cs", App(2)), .. (featureFiles ?? []).Select(f => (f.Item1, (string?)f.Item2))]);
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha;
        h.Ado.TargetCommit = h.MainSha;
        var id = 20;
        foreach (var f in featureFiles ?? []) h.Ado.Changes["/" + f.Item1] = id++;
        h.Llm.Script = (_, _) => LlmReply.Submit("ok", []);
        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, builtInOnly, [.. disabled ?? [], .. NewOff.Except(enable ?? [])]);
        return h;
    }

    private static void Push(Harness h, string message, params (string, string?)[] files) => h.PushFeature(message, files);

    private static async Task<List<FindingRow>> RowsAsync(Harness h, string? source = null) =>
        (await h.Findings()).Where(r => source is null || r.Source == source).ToList();

    private static void Flatten(JsonNode? n, StringBuilder sb)
    {
        switch (n)
        {
            case JsonValue v when v.TryGetValue<string>(out var s): sb.Append(s).Append('\n'); break;
            case JsonObject o: foreach (var kv in o) Flatten(kv.Value, sb); break;
            case JsonArray a: foreach (var x in a) Flatten(x, sb); break;
        }
    }

    /// <summary>Everything the system stored, logged, posted or sent: every cell of every table, logs, threads, statuses, all requests to Azure DevOps and to the model (raw and decoded).</summary>
    private static async Task<string> EverythingAsync(Harness h)
    {
        var sb = new StringBuilder();
        await using (var c = await h.Get<Db>().OpenAsync())
        {
            List<string> tables = [];
            await using (var cmd = c.CreateCommand())
            {
                cmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table'";
                await using var r = await cmd.ExecuteReaderAsync();
                while (await r.ReadAsync()) tables.Add(r.GetString(0));
            }
            foreach (var t in tables)
            {
                await using var cmd = c.CreateCommand();
                cmd.CommandText = $"SELECT * FROM {t}";
                await using var r = await cmd.ExecuteReaderAsync();
                while (await r.ReadAsync())
                    for (var i = 0; i < r.FieldCount; i++) sb.Append(r.IsDBNull(i) ? "" : Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture)).Append('\n');
            }
        }
        sb.Append(h.Logs.All()).Append('\n');
        lock (h.Ado.Threads) foreach (var t in h.Ado.Threads) { sb.Append(t.ToJsonString()).Append('\n'); Flatten(t, sb); }
        foreach (var s in h.Ado.Statuses) sb.Append(s.Description).Append('\n').Append(s.TargetUrl).Append('\n');
        foreach (var r in h.Ado.Snapshot()) { sb.Append(r.Body).Append('\n'); try { Flatten(JsonNode.Parse(r.Body), sb); } catch (JsonException) { } }
        string[] bodies; lock (h.Llm.Bodies) bodies = [.. h.Llm.Bodies];
        foreach (var b in bodies) { sb.Append(b).Append('\n'); Flatten(JsonNode.Parse(b), sb); }
        return sb.ToString();
    }

    private static string Comment(Harness h, FindingRow r) => h.Ado.Thread((int)r.ThreadId!)!["comments"]![0]!["content"]!.ToString();

    private static void AssertGone(string everything, params string[] values)
    {
        foreach (var v in values) Assert.DoesNotContain(v, everything, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_secret_in_an_added_line_fails_the_gate_gets_a_comment_and_appears_nowhere()
    {
        await using var h = await NewAsync(featureFiles: [("src/settings.js", $"const token = \"{FakeSecrets.GitHub}\";\nconst count = 1;\n")]);
        h.Llm.Script = (_, _) => LlmReply.Submit($"The token {FakeSecrets.GitHub} is hard-coded.",
            [LlmReply.Finding("high", "src/settings.js", 1, "Hard-coded token", "security", $"The value {FakeSecrets.GitHub} must not be in code.", $"Remove {FakeSecrets.GitHub}.")]);
        var scan = await h.ScanAsync();

        Assert.Equal("failed", scan.Status);
        var secret = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal(("github-token", "high", false, true, 1), (secret.RuleId, secret.Severity, secret.Existing, secret.Anchored, secret.Line));
        Assert.Contains("[REDACTED:github-token]", secret.LineText, StringComparison.Ordinal);
        var ai = Assert.Single(await RowsAsync(h, "ai"));
        Assert.Contains("[REDACTED:github-token]", ai.LineText, StringComparison.Ordinal);
        Assert.DoesNotContain(FakeSecrets.GitHub, ai.Body + ai.Suggestion + scan.Summary, StringComparison.Ordinal);

        var text = Comment(h, secret);
        Assert.Contains("Rotate", text, StringComparison.Ordinal);
        Assert.Contains("Git history", text, StringComparison.Ordinal);
        Assert.Contains("It starts with `ghp_`.", text, StringComparison.Ordinal); // at most the first 4 characters
        Assert.Equal(2, h.Ado.FindingThreads().Count);

        Assert.All(h.Ado.Statuses, s => Assert.StartsWith("PR scan", s.Description, StringComparison.Ordinal));
        Assert.Contains("PR scan in progress (secrets, code rules, config rules, size checks, AI review)", h.Ado.Statuses[0].Description, StringComparison.Ordinal);
        Assert.StartsWith("PR scan failed (", h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
        Assert.DoesNotContain("AI scan", await EverythingAsync(h), StringComparison.Ordinal);

        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub, FakeSecrets.GitHub[4..]);
        // the AI was told about the built-in finding, without an id
        var prompt = h.Llm.Decoded(0);
        Assert.Contains("Already reported by the built-in checks", prompt, StringComparison.Ordinal);
        Assert.Contains("src/settings.js:1 [high] Hard-coded secret: a GitHub token", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain($"- id {secret.Id}:", prompt, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Every_secret_format_is_found_in_a_pr_placeholders_are_not_and_no_value_is_kept()
    {
        var lines = FakeSecrets.Lines().Select(l => l.Line).ToList();
        var secretsPart = string.Join("\n", lines) + "\n" + FakeSecrets.PrivateKeyBlock() + "\n";
        var placeholderStart = secretsPart.Count(c => c == '\n') + 1;
        var file = secretsPart + string.Join("\n", FakeSecrets.NotSecrets) + "\n";
        await using var h = await NewAsync(featureFiles: [("config/all.txt", file)]);
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var rows = await RowsAsync(h, "secrets");
        foreach (var rule in FakeSecrets.Lines().Select(l => l.Rule).Distinct()) Assert.Contains(rows, r => r.RuleId == rule);
        Assert.Contains(rows, r => r.RuleId == "private-key" && r.Severity == "critical");
        Assert.Equal(lines.Count + 1, rows.Count);
        Assert.DoesNotContain(rows, r => r.Line >= placeholderStart);
        Assert.All(rows, r => Assert.True(r.Severity is "high" or "critical"));
        var everything = await EverythingAsync(h);
        AssertGone(everything, FakeSecrets.GitHub, FakeSecrets.AwsKey, FakeSecrets.AwsSecret, FakeSecrets.Slack, FakeSecrets.Google, FakeSecrets.Anthropic, FakeSecrets.OpenAi,
            FakeSecrets.Npm, FakeSecrets.NuGet, FakeSecrets.GitLab, FakeSecrets.Jwt, FakeSecrets.StorageKey, FakeSecrets.AdClientSecret, FakeSecrets.SasSig, FakeSecrets.DbPassword,
            FakeSecrets.UrlPassword, FakeSecrets.AssignedSecret, FakeSecrets.KeyLine(0), FakeSecrets.KeyLine(1), FakeSecrets.KeyLine(3));
    }

    [Fact]
    public async Task A_made_up_password_in_a_test_does_not_fail_the_pr_but_a_real_token_there_does()
    {
        await using var h = await NewAsync(builtInOnly: true, featureFiles: [("tests/login.test.ts", $"const password = \"{FakeSecrets.AssignedSecret}\";\n")]);
        Assert.Equal("succeeded", (await h.ScanAsync()).Status);
        var row = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal(("secret-assignment", "medium"), (row.RuleId, row.Severity));
        Assert.Contains("rated medium", row.Body, StringComparison.Ordinal);

        Push(h, "token", ("tests/api.test.ts", $"const t = \"{FakeSecrets.GitHub}\";\n"));
        Assert.Equal("failed", (await h.ScanAsync()).Status);
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub, FakeSecrets.AssignedSecret);
    }

    [Fact]
    public async Task A_secret_in_a_lock_file_is_found_although_the_AI_skips_that_file()
    {
        await using var h = await NewAsync(featureFiles: [("package-lock.json", $"{{\n  \"registry\": \"{FakeSecrets.GitHub}\"\n}}\n")]);
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var row = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal(("package-lock.json", 2), (row.File, row.Line));
        Assert.Contains(await h.Get<ScanStore>().SkippedAsync(scan.Id), s => s.Path == "package-lock.json" && s.Reason.Contains("skip pattern", StringComparison.Ordinal));
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub);
    }

    [Fact]
    public async Task Secrets_in_unchanged_files_and_parts_of_a_private_key_never_reach_the_model_through_a_tool()
    {
        await using var h = await NewAsync(baseFiles: [("config/prod.env", $"TOKEN={FakeSecrets.GitHub}\nMODE=prod\n"), ("keys/id.pem", FakeSecrets.PrivateKeyBlock(6) + "\n")]);
        h.Llm.Script = (req, _) => req["messages"]!.AsArray().Any(m => m!["role"]!.ToString() == "tool")
            ? LlmReply.Submit("ok", [])
            : LlmReply.ToolCalls(("read_file", new { path = "config/prod.env" }), ("read_file", new { path = "keys/id.pem", start_line = 3, end_line = 5 }),
                ("read_file", new { path = "keys/id.pem", start_line = 1, end_line = 3 }), ("read_file", new { path = "keys/id.pem", start_line = 6, end_line = 8 }),
                ("search", new { pattern = "TOKEN" }));
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var tools = JsonNode.Parse(h.Llm.Bodies[1])!["messages"]!.AsArray().Where(m => m!["role"]!.ToString() == "tool").Select(m => m!["content"]!.ToString()).ToList();
        Assert.Equal(5, tools.Count);
        Assert.Contains("[REDACTED:github-token]", tools[0], StringComparison.Ordinal);
        Assert.Contains("[REDACTED:github-token]", tools[4], StringComparison.Ordinal);
        Assert.Contains("MODE=prod", tools[0], StringComparison.Ordinal);
        Assert.Contains("3: [REDACTED:key-material]", tools[1], StringComparison.Ordinal);
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub, FakeSecrets.KeyLine(0), FakeSecrets.KeyLine(1), FakeSecrets.KeyLine(2), FakeSecrets.KeyLine(3), FakeSecrets.KeyLine(4), FakeSecrets.KeyLine(5));
    }

    [Fact]
    public async Task Waiving_one_secret_never_covers_another_on_the_same_line_and_the_waiver_survives_rescans_and_a_moved_line()
    {
        var line = $"const a = \"{FakeSecrets.GitHub}\", b = \"{FakeSecrets.AwsKey}\";\n";
        await using var h = await NewAsync(featureFiles: [("src/two.js", line)]);
        await h.ScanAsync();
        var rows = await RowsAsync(h, "secrets");
        Assert.Equal(2, rows.Count);
        var gh = rows.Single(r => r.RuleId == "github-token");
        var aws = rows.Single(r => r.RuleId == "aws-access-key");
        Assert.Equal("critical", aws.Severity);
        Assert.NotEqual(gh.Fingerprint, aws.Fingerprint);

        h.Ado.PersonSetsStatus((int)gh.ThreadId!, "wontFix", "Alice");
        var again = await h.ScanAsync(rescan: true);
        Assert.Equal("failed", again.Status); // the AWS key is still open
        rows = await RowsAsync(h, "secrets");
        Assert.Equal(new[] { gh.Id, aws.Id }.Order(), rows.Select(r => r.Id).Order());
        Assert.True(rows.Single(r => r.Id == gh.Id).Waived);
        Assert.False(rows.Single(r => r.Id == aws.Id).Waived);

        // The line moves: identity does not depend on the line number.
        Push(h, "move", ("src/two.js", "// header\n" + line));
        await h.ScanAsync();
        rows = await RowsAsync(h, "secrets");
        Assert.Equal(2, rows.Count);
        Assert.Equal(2, rows.Single(r => r.Id == gh.Id).Line);
        Assert.True(rows.Single(r => r.Id == gh.Id).Waived);
        Assert.False(rows.Single(r => r.Id == aws.Id).Waived);
        Assert.Equal(2, h.Ado.FindingThreads().Count);

        h.Ado.PersonSetsStatus((int)aws.ThreadId!, "byDesign", "Bob");
        var last = await h.ScanAsync(rescan: true);
        Assert.Equal("succeeded", last.Status);
        Assert.Equal("succeeded", h.Ado.Statuses.Last().State);
    }

    [Fact]
    public async Task A_built_in_finding_is_fixed_when_it_is_removed_and_comes_back_as_the_same_row()
    {
        await using var h = await NewAsync(featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        await h.ScanAsync();
        var row = Assert.Single(await RowsAsync(h, "secrets"));

        var fixedCommit = h.PushFeature("remove", ("src/s.js", "const t = process.env.TOKEN;\n"));
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var after = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal((row.Id, FindingState.Fixed, fixedCommit), (after.Id, after.State, after.FixedCommit));
        Assert.Equal("fixed", h.Ado.Thread((int)row.ThreadId!)!["status"]!.ToString());
        Assert.Contains(h.Ado.Replies((int)row.ThreadId!), r => r.Contains("Fixed in commit", StringComparison.Ordinal));

        Push(h, "again", ("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n"));
        var back = await h.ScanAsync();
        Assert.Equal("failed", back.Status);
        var reopened = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal((row.Id, FindingState.Open), (reopened.Id, reopened.State));
        Assert.Equal("active", h.Ado.Thread((int)row.ThreadId!)!["status"]!.ToString());
        Assert.Contains(h.Ado.Replies((int)row.ThreadId!), r => r.Contains("came back", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_finding_stays_open_when_its_file_could_not_be_scanned_and_the_file_is_listed()
    {
        await using var h = await NewAsync(new() { ["PrScan:Scan:MaxScanFileBytes"] = "2048" }, featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        await h.ScanAsync();
        var row = Assert.Single(await RowsAsync(h, "secrets"));

        // Bigger than the limit now, and the secret is gone from view: the scanner cannot say it is fixed.
        Push(h, "pad", ("src/s.js", string.Concat(Enumerable.Range(0, 400).Select(i => $"// padding line {i}\n"))));
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var still = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal((row.Id, FindingState.Open), (still.Id, still.State));
        Assert.Contains(await h.Get<ScanStore>().SkippedAsync(scan.Id), s => s.Path == "src/s.js" && s.Reason.StartsWith("not scanned by the secrets scanner: the file is larger than", StringComparison.Ordinal));
        Assert.Contains("Not fully scanned", h.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);

        Push(h, "small again", ("src/s.js", "const t = 1;\n"));
        await h.ScanAsync();
        Assert.Equal(FindingState.Fixed, Assert.Single(await RowsAsync(h, "secrets")).State);
    }

    [Theory]
    [InlineData("throw", "the boom scanner failed")]
    [InlineData("hang", "the boom scanner timed out")]
    [InlineData("ignores-token", "the boom scanner timed out")]
    public async Task A_scanner_that_fails_or_runs_too_long_makes_the_scan_an_error(string mode, string message)
    {
        // Only the injected scanner runs: the built-in ones are switched off, so how fast this machine is cannot decide which scanner times out.
        await using var h = await NewAsync(new() { ["PrScan:Scan:ScannerTimeoutSeconds"] = "1" }, configure: s => s.AddSingleton<IScanner>(new BoomScanner(mode)),
            featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")], disabled: AllScanners);
        var scan = await h.ScanAsync();
        Assert.Equal("error", scan.Status);
        Assert.Equal(message, scan.Error);
        Assert.Equal("error", h.Ado.Statuses.Last().State);
        Assert.Equal($"PR scan error: {message}", h.Ado.Statuses.Last().Description);
        Assert.DoesNotContain(h.Ado.Statuses, s => s.State is "succeeded" or "failed");
        Assert.Empty(await h.Findings()); // nothing is saved from a scan that errored
        Assert.Equal(0, h.Llm.Calls);
        AssertGone(await EverythingAsync(h), "LEAK-", FakeSecrets.GitHub);
    }

    [Fact]
    public async Task Built_in_only_makes_no_model_call_names_no_AI_and_still_fails_the_gate_on_a_secret()
    {
        await using var h = await NewAsync(featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")], builtInOnly: true);
        // A provider that is not configured must not matter: none is resolved.
        await h.Get<RepoStore>().UpdateSettingsAsync(h.Ado.RepoId, true, "not-configured", "high", false);
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        Assert.Equal(0, h.Llm.Calls);
        Assert.Null(scan.Provider);
        Assert.Equal("built-in only", scan.ReviewKind);
        Assert.Equal(["pending", "failed"], h.Ado.Statuses.Select(s => s.State));
        Assert.Equal("PR scan in progress (secrets, code rules, config rules, size checks)", h.Ado.Statuses[0].Description);
        Assert.Equal("PR scan failed (secrets, code rules, config rules, size checks): 1 high (gate: high or higher)", h.Ado.Statuses[1].Description);
        var all = string.Join("\n", h.Ado.Statuses.Select(s => s.Description)) + string.Join("\n", h.Ado.Threads.Select(t => t.ToJsonString()));
        Assert.DoesNotMatch(@"\bAI\b", all);
        Assert.Single(h.Ado.FindingThreads());
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub);
    }

    [Fact]
    public async Task Switching_the_AI_off_keeps_its_findings_open_and_switching_it_on_again_reviews_everything()
    {
        await using var h = await NewAsync();
        h.Llm.Script = (_, _) => LlmReply.Submit("s", [LlmReply.Finding("medium", "src/app.cs", 7, "Noisy output", "maintainability")]);
        await h.ScanAsync();
        var ai = Assert.Single(await RowsAsync(h, "ai"));
        var calls = h.Llm.Calls;

        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, true, NewOff);
        Push(h, "built-in only", ("src/new.js", "const n = 1;\n"));
        var scan = await h.ScanAsync();
        Assert.Equal(calls, h.Llm.Calls);
        Assert.Equal("succeeded", scan.Status);
        var kept = Assert.Single(await RowsAsync(h, "ai"));
        Assert.Equal((ai.Id, FindingState.Open), (kept.Id, kept.State));
        Assert.Contains((await h.Get<ScanStore>().FilesAsync(scan.Id)), f => f.Outcome == FileOutcome.Skipped);

        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, false, NewOff);
        Push(h, "ai again", ("src/new.js", "const n = 2;\n"));
        var back = await h.ScanAsync();
        Assert.Equal("full", back.ReviewKind);
        Assert.Contains("AI review was switched on", back.ReviewNote, StringComparison.Ordinal);
        Assert.True(h.Llm.Calls > calls);
    }

    [Fact]
    public async Task A_switched_off_scanner_closes_its_open_findings_with_its_own_reason()
    {
        await using var h = await NewAsync(featureFiles: [("src/q.cs", "class Q { string F(int id) { return \"SELECT * FROM t WHERE id=\" + id; } }\n"), ("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        await h.ScanAsync();
        var code = Assert.Single(await RowsAsync(h, "code"));
        Assert.Equal("cs-sql-concat", code.RuleId);
        Assert.Single(await RowsAsync(h, "secrets"));

        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, false, ["code", .. NewOff]);
        var scan = await h.ScanAsync(rescan: true);
        Assert.Equal("failed", scan.Status); // the secret is still there
        var closed = Assert.Single(await RowsAsync(h, "code"));
        Assert.Equal((FindingState.Fixed, "this check was switched off for the repository"), (closed.State, closed.Reason));
        Assert.Equal(FindingState.Open, Assert.Single(await RowsAsync(h, "secrets")).State);
        Assert.Equal("closed", h.Ado.Thread((int)code.ThreadId!)!["status"]!.ToString());
        Assert.Contains(h.Ado.Replies((int)code.ThreadId!), r => r.StartsWith("Closed in commit", StringComparison.Ordinal) && r.Contains("switched off", StringComparison.Ordinal));
        Assert.DoesNotContain("code rules", h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
        Assert.Contains("secrets", h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_built_in_and_an_AI_finding_on_one_line_stay_separate_and_the_AI_cannot_name_a_built_in_row()
    {
        await using var h = await NewAsync(featureFiles: [("src/q.cs", "class Q\n{\n    string F(int id) { return \"SELECT * FROM t WHERE id=\" + id; }\n}\n")]);
        h.Llm.Script = (_, _) => LlmReply.Submit("s", [LlmReply.Finding("high", "src/q.cs", 3, "SQL injection", "security")]);
        await h.ScanAsync();
        var rows = await h.Findings();
        var built = rows.Single(r => r.Source == "code");
        var ai = rows.Single(r => r.Source == "ai");
        Assert.Equal((3, 3), (built.Line, ai.Line));
        Assert.NotEqual(built.Fingerprint, ai.Fingerprint);

        // A person waives the AI finding: the built-in one on the same line stays open and not waived.
        h.Ado.PersonSetsStatus((int)ai.ThreadId!, "wontFix", "Alice");
        // Second scan: the model first tries to claim the built-in row as its own, which is refused.
        var step = 0;
        h.Llm.Script = (_, _) => ++step == 1
            ? LlmReply.Submit("s", [LlmReply.Finding("high", "src/q.cs", 3, "SQL injection", "security", knownId: built.Id)])
            : LlmReply.Submit("s", []);
        Push(h, "again", ("src/q.cs", "class Q\n{\n    string F(int id) { return \"SELECT * FROM t WHERE id=\" + id; }\n    int Z() => 1;\n}\n"));
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var prompt = h.Llm.Decoded(h.Llm.Calls - 2);
        Assert.DoesNotContain($"- id {built.Id}:", prompt, StringComparison.Ordinal);
        Assert.True(prompt.Contains($"- id {ai.Id}:", StringComparison.Ordinal), prompt);
        Assert.Contains("Already reported by the built-in checks", prompt, StringComparison.Ordinal);
        Assert.Contains("is not one of the listed earlier finding ids", h.Llm.Decoded(h.Llm.Calls - 1), StringComparison.Ordinal);

        rows = await h.Findings();
        Assert.Equal(2, rows.Count);
        Assert.False(rows.Single(r => r.Source == "code").Waived);
        Assert.True(rows.Single(r => r.Source == "ai").Waived);
        Assert.Equal(built.Id, rows.Single(r => r.Source == "code").Id);
    }

    [Fact]
    public async Task An_incremental_AI_review_still_runs_every_scanner_over_every_file()
    {
        await using var h = await NewAsync(featureFiles: [("src/q.cs", "class Q { string F(int id) { return \"SELECT * FROM t WHERE id=\" + id; } }\n")]);
        var first = await h.ScanAsync();
        Assert.Equal("full", first.ReviewKind);
        var code = Assert.Single(await RowsAsync(h, "code"));

        Push(h, "more", ("src/other.js", "const x = 1;\n"), ("package-lock.json", $"{{\"t\":\"{FakeSecrets.GitHub}\"}}\n"));
        var scan = await h.ScanAsync();
        Assert.Equal("incremental", scan.ReviewKind);
        // q.cs was carried over by the AI, yet its built-in finding is still reported (not closed for being "not scanned"), and the lock file was scanned.
        Assert.Equal(FindingState.Open, (await RowsAsync(h, "code")).Single(r => r.Id == code.Id).State);
        Assert.Contains(await RowsAsync(h, "secrets"), r => r.File == "package-lock.json");
        Assert.Equal("failed", scan.Status);
    }

    [Fact]
    public async Task Existing_secrets_in_touched_files_are_report_only_with_no_comment_and_no_gate_effect()
    {
        await using var h = await NewAsync(baseFiles: [("src/old.js", $"const t = \"{FakeSecrets.GitHub}\";\nconst n = 1;\n")], featureFiles: [("src/old.js", $"const t = \"{FakeSecrets.GitHub}\";\nconst n = 2;\n")]);
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var row = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.True(row.Existing);
        Assert.False(row.Anchored);
        Assert.Empty(h.Ado.FindingThreads());
        Assert.Contains("Existing problems in touched files (report only, not counted by the gate): 1", h.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);
        Assert.StartsWith("PR scan passed", h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
        Assert.Contains("no open findings", h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
        await h.ScanAsync(rescan: true);
        Assert.Single(await RowsAsync(h, "secrets"));

        // Adding another secret to the same file does count.
        Push(h, "new", ("src/old.js", $"const t = \"{FakeSecrets.GitHub}\";\nconst a = \"{FakeSecrets.AwsKey}\";\n"));
        var failed = await h.ScanAsync();
        Assert.Equal("failed", failed.Status);
        var rows = await RowsAsync(h, "secrets");
        Assert.Equal([false, true], rows.Select(r => r.Existing).Order());
        Assert.Single(h.Ado.FindingThreads());
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub, FakeSecrets.AwsKey);
    }

    [Fact]
    public async Task A_50_MB_single_line_file_and_pathological_input_finish_quickly_and_are_listed()
    {
        await using var h = await NewAsync(new() { ["PrScan:Scan:ScannerTimeoutSeconds"] = "120" }, builtInOnly: true, featureFiles:
        [
            ("big/one-line.js", new string('a', 50_000_000)),
            ("big/evil.js", string.Concat(Enumerable.Repeat("ghp_", 700_000))),
            ("big/quotes.js", "const q = \"SELECT " + new string('x', 1_500_000) + "\" +\n"),
            ("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n"),
        ]);
        // Finishing inside the scanner timeout (120 s here) is the contract; a failed status (not error) shows no scanner timed out.
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        Assert.Single(await RowsAsync(h, "secrets"));
        var skipped = await h.Get<ScanStore>().SkippedAsync(scan.Id);
        Assert.Contains(skipped, s => s.Path == "big/one-line.js" && s.Reason.Contains("larger than", StringComparison.Ordinal));
        Assert.Contains(skipped, s => s.Path == "big/evil.js" && s.Reason.Contains("too long to scan", StringComparison.Ordinal));
        Assert.Contains(skipped, s => s.Path == "big/quotes.js" && s.Reason.Contains("too long to scan", StringComparison.Ordinal));
        Assert.Contains("Not fully scanned", h.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_file_name_that_cannot_be_read_safely_is_listed_and_does_not_stop_the_scan()
    {
        await using var h = await NewAsync(builtInOnly: true, featureFiles: [("src/odd\\name.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Contains(await h.Get<ScanStore>().SkippedAsync(scan.Id), s => s.Reason.Contains("file name cannot be read safely", StringComparison.Ordinal));
        Assert.Empty(await RowsAsync(h, "secrets"));
    }

    private static string Method(string name, int lines) =>
        $"    void {name}(List<int> xs)\n    {{\n{string.Concat(Enumerable.Range(0, lines).Select(i => $"        var step{name}{i} = xs.Count + {i};\n"))}    }}\n";

    [Fact]
    public async Task Size_checks_report_only_what_the_pr_adds_never_above_medium_and_never_fail_the_gate()
    {
        var cfg = new Dictionary<string, string?>
        {
            ["PrScan:Scan:SizeMaxFileLines"] = "60", ["PrScan:Scan:SizeMaxFunctionLines"] = "20", ["PrScan:Scan:SizeMaxNesting"] = "3", ["PrScan:Scan:SizeDuplicateLines"] = "10",
        };
        var legacy = "class Legacy\n{\n" + Method("Old", 70) + "}\n";
        var big = "class Big\n{\n" + Method("Long", 40) + "    void Deep(bool a, bool b, bool c, bool d, bool e)\n    {\n        if (a)\n        {\n            if (b)\n            {\n                if (c)\n                {\n                    if (d)\n                    {\n                        Run(e);\n                    }\n                }\n            }\n        }\n    }\n}\n";
        string Block(string x) => string.Concat(Enumerable.Range(0, 12).Select(i => $"        var total{i} = items.Where(x => x.Price > {i}).Sum(x => x.Price * x.Qty); // {x}".Replace(" // " + x, "") + "\n"));
        await using var h = await NewAsync(cfg, baseFiles: [("src/Legacy.cs", legacy)], featureFiles:
        [
            ("src/Legacy.cs", legacy.Replace("class Legacy\n{\n", "class Legacy\n{\n    int a;\n    int b;\n")),
            ("src/Big.cs", big),
            ("src/Copy1.cs", "class C1\n{\n    void M(List<Item> items)\n    {\n" + Block("a") + "    }\n}\n"),
            ("src/Copy2.cs", "class C2\n{\n    void N(List<Item> items)\n    {\n        Log();\n" + Block("b") + "    }\n}\n"),
        ]);
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var rows = await RowsAsync(h, "size");
        var ids = rows.Select(r => r.RuleId).ToHashSet();
        Assert.Contains("size-large-file", ids);
        Assert.Contains("size-long-function", ids);
        Assert.Contains("size-deep-nesting", ids);
        Assert.Contains("size-duplicate-block", ids);
        Assert.All(rows, r => Assert.True(r.Severity is "low" or "medium"));
        Assert.DoesNotContain(rows, r => r.File == "src/Legacy.cs");
        Assert.Equal("src/Copy2.cs", rows.Single(r => r.RuleId == "size-duplicate-block").File);

        // Making the already huge file clearly worse does count.
        Push(h, "grow", ("src/Legacy.cs", legacy.Replace("class Legacy\n{\n", "class Legacy\n{\n" + string.Concat(Enumerable.Range(0, 15).Select(i => $"    int f{i};\n")))));
        await h.ScanAsync();
        Assert.Contains(await RowsAsync(h, "size"), r => r.File == "src/Legacy.cs" && r.RuleId == "size-large-file");
    }

    [Fact]
    public async Task Code_and_config_rules_report_added_lines_with_exact_positions_and_rescans_do_not_duplicate()
    {
        await using var h = await NewAsync(featureFiles:
        [
            ("web.config", "<configuration>\n  <system.web>\n    <compilation debug=\"true\" />\n    <!-- <customErrors mode=\"Off\" /> -->\n  </system.web>\n</configuration>\n"),
            ("Dockerfile", "FROM node:latest\n# USER root\nUSER root\n"),
            ("src/a.js", "// eval(x)\nconst r = eval(input);\n"),
        ]);
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status); // curl|sh and root user are medium; eval is high
        var rows = await h.Findings();
        Assert.Equal(["config-debug-enabled@3", "docker-latest-tag@1", "docker-root-user@3", "js-eval@2"], rows.Select(r => $"{r.RuleId}@{r.Line}").Order());
        Assert.All(rows, r => Assert.True(r.Anchored));
        var t = h.Ado.FindingThreads().Single(x => x["comments"]![0]!["content"]!.ToString().Contains("eval", StringComparison.Ordinal));
        Assert.Equal(2, (int)t["threadContext"]!["rightFileStart"]!["line"]!);
        await h.ScanAsync(rescan: true);
        Assert.Equal(4, (await h.Findings()).Count);
        Assert.Equal(4, h.Ado.FindingThreads().Count);
    }

    private static string Join(params string[] lines) => string.Join("\n", lines) + "\n";

    private static byte[] Utf16(string s, bool bigEndian = false) =>
        [.. new System.Text.UnicodeEncoding(bigEndian, true).GetPreamble(), .. new System.Text.UnicodeEncoding(bigEndian, false).GetBytes(s)];

    [Fact]
    public async Task A_high_finding_is_never_cut_by_the_per_file_limit_and_a_cut_file_keeps_its_open_findings_open()
    {
        var many = string.Concat(Enumerable.Range(0, 60).Select(i => $"document.write(part{i});\n")) + "eval(userInput);\n";
        await using var h = await NewAsync(featureFiles: [("src/many.js", many), ("src/keep.js", "debugger;\n")], disabled: ["secrets", "config", "size"]);
        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var rows = await RowsAsync(h, "code");
        Assert.Contains(rows, r => r.RuleId == "js-eval" && r.File == "src/many.js" && r.Line == 61);
        Assert.Equal(50, rows.Count(r => r.File == "src/many.js"));
        var cut = Assert.Single(await h.Get<ScanStore>().SkippedAsync(scan.Id), s => s.Path == "src/many.js");
        Assert.StartsWith("not scanned by the code rules scanner: only the 50 most serious of 61", cut.Reason, StringComparison.Ordinal);
        var debugger = Assert.Single(rows, r => r.File == "src/keep.js");

        // Next scan: keep.js now has 50 other medium findings before its debugger line, so the debugger finding is cut. It is not "fixed".
        Push(h, "more", ("src/keep.js", string.Concat(Enumerable.Range(0, 50).Select(i => $"document.write(p{i});\n")) + "debugger;\n"));
        await h.ScanAsync(rescan: true);
        var after = (await RowsAsync(h, "code")).Single(r => r.Id == debugger.Id);
        Assert.Equal(FindingState.Open, after.State);
        Assert.NotEqual("fixed", h.Ado.Thread((int)after.ThreadId!)!["status"]!.ToString());
    }

    [Fact]
    public async Task Files_in_utf16_are_scanned_with_their_added_lines_found_by_comparison_and_other_binary_files_keep_their_findings()
    {
        var baseConfig = Join("<configuration>", "  <appSettings>", $"    <add key=\"OldToken\" value=\"{FakeSecrets.GitHub2}\" />", "    <add key=\"Mode\" value=\"production-mode\" />", "  </appSettings>", "</configuration>");
        var newConfig = Join("<configuration>", "  <appSettings>", $"    <add key=\"OldToken\" value=\"{FakeSecrets.GitHub2}\" />", "    <add key=\"Mode\" value=\"production-mode\" />",
            $"    <add key=\"DbPassword\" value=\"{FakeSecrets.AssignedSecret}\" />", "  </appSettings>", "  <system.web>", "    <compilation debug=\"true\" />", "  </system.web>", "</configuration>");
        await using var h = await NewAsync(featureFiles: [("res/notes.dat", $"token = \"{FakeSecrets.GitHub}\"\n"), ("legacy/app.config", Join("<a>", $"  <Password>{FakeSecrets.AssignedSecret}</Password>", "</a>"))]);
        // web.config exists in UTF-16 (BE) before the PR and is edited in the PR (LE would do too)
        h.Git.Run("checkout", "-q", "main");
        h.MainSha = h.Git.CommitBytes("base config", ("web.config", Utf16(baseConfig, bigEndian: true)));
        h.Git.Run("checkout", "-q", "feature");
        h.Git.Run("rebase", "-q", "main");
        h.Git.Run("checkout", "-q", "main");
        h.Ado.TargetCommit = h.MainSha;
        h.PushFeatureBytes("edit config", ("web.config", Utf16(newConfig, bigEndian: true)));

        var scan = await h.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var secrets = await RowsAsync(h, "secrets");
        // the new line (5) is a finding; the old token on line 3 was already there: report-only
        Assert.Contains(secrets, r => r.File == "web.config" && r.Line == 5 && r.RuleId == "secret-assignment" && !r.Existing);
        Assert.Contains(secrets, r => r.File == "web.config" && r.Line == 3 && r.RuleId == "github-token" && r.Existing);
        Assert.Contains(await RowsAsync(h, "config"), r => r.File == "web.config" && r.Line == 8 && r.RuleId == "config-debug-enabled");
        Assert.DoesNotContain(await RowsAsync(h, "config"), r => r.Line != 8);
        var all = await EverythingAsync(h);
        AssertGone(all, FakeSecrets.GitHub, FakeSecrets.GitHub2, FakeSecrets.AssignedSecret);

        // Both text-named and other files turn into binary data: their open findings stay open
        var legacy = Assert.Single(secrets, r => r.File == "legacy/app.config");
        var dat = Assert.Single(secrets, r => r.File == "res/notes.dat");
        var garbage = Enumerable.Range(0, 3000).Select(i => (byte)(i % 7 == 0 ? 0 : (i * 31 + 5) % 251)).ToArray();
        h.PushFeatureBytes("binary", ("legacy/app.config", garbage), ("res/notes.dat", garbage));
        var again = await h.ScanAsync();
        var rows = await RowsAsync(h, "secrets");
        Assert.Equal(FindingState.Open, rows.Single(r => r.Id == legacy.Id).State);
        Assert.Equal(FindingState.Open, rows.Single(r => r.Id == dat.Id).State);
        var skipped = await h.Get<ScanStore>().SkippedAsync(again.Id);
        Assert.Contains(skipped, s => s.Path == "legacy/app.config" && s.Reason.Contains("looks like text by its name but holds binary data", StringComparison.Ordinal));
        Assert.DoesNotContain(skipped, s => s.Path == "res/notes.dat" && s.Reason.StartsWith("not scanned by", StringComparison.Ordinal)); // an image-like file is not nagged about
    }

    [Fact]
    public async Task A_secret_that_is_only_edited_or_moved_is_report_only_but_a_second_copy_still_counts()
    {
        var line = $"const token = \"{FakeSecrets.GitHub}\";";
        await using var h = await NewAsync(baseFiles: [("src/a.js", Join(line, "const n = 1;")), ("src/gone.js", Join("// old", line))], featureFiles: [("src/a.js", Join("export " + line, "const n = 2;"))]);
        h.Git.Run("checkout", "-q", "feature");
        h.FeatureSha = h.Git.Commit("move", ("src/gone.js", null), ("src/moved.js", Join("// new home", line)));
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha;
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        var rows = await RowsAsync(h, "secrets");
        Assert.NotEmpty(rows);
        Assert.All(rows, r => Assert.True(r.Existing, $"{r.File}:{r.Line} must be report-only"));
        Assert.Empty(h.Ado.FindingThreads());

        // a third copy of the value (two were in the earlier files) is one new finding
        Push(h, "copy", ("src/b.js", Join(line)));
        var next = await h.ScanAsync();
        Assert.Equal("failed", next.Status);
        var open = (await RowsAsync(h, "secrets")).Where(r => !r.Existing).ToList();
        Assert.Single(open); // three copies now, two were there before (which copy is the new one is decided by path order)
        AssertGone(await EverythingAsync(h), FakeSecrets.GitHub);
    }

    [Fact]
    public async Task A_rule_hit_on_an_edited_moved_or_renamed_line_is_not_new_and_a_second_copy_counts_once()
    {
        await using var h = await NewAsync(baseFiles: [("src/a.js", Join("function f(x) {", "  eval(x);", "}")), ("src/old.js", Join("eval(payload);"))],
            featureFiles: [("src/a.js", Join("function f(x) {", "    if (x) {", "      eval(x);", "    }", "}"))]);
        h.Git.Run("checkout", "-q", "feature");
        h.FeatureSha = h.Git.Commit("rename", ("src/old.js", null), ("src/new.js", Join("// moved", "eval(payload);")));
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha;
        var scan = await h.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Empty(await RowsAsync(h, "code"));

        Push(h, "copy", ("src/a.js", Join("function f(x) {", "    if (x) {", "      eval(x);", "      eval(x);", "      eval(x);", "    }", "}")));
        var next = await h.ScanAsync();
        Assert.Equal("failed", next.Status);
        Assert.Equal(2, (await RowsAsync(h, "code")).Count); // three copies now, one was there before
    }

    [Fact]
    public async Task The_status_and_summary_name_what_ran_in_that_scan_and_the_summary_does_not_count_existing_findings_as_fixed()
    {
        await using var h = await NewAsync(baseFiles: [("src/old.js", Join($"const t = \"{FakeSecrets.GitHub}\";"))], featureFiles: [("src/old.js", Join($"const t = \"{FakeSecrets.GitHub}\";", "const n = 2;"))]);
        var scan = await h.ScanAsync();
        const string ran = "secrets, code rules, config rules, size checks, AI review";
        var stored = await h.Get<ScanStore>().GetAsync(scan.Id);
        Assert.Equal(ran, stored!.Checks);
        Assert.Contains(ran, h.Ado.Statuses.Last().Description, StringComparison.Ordinal);

        // The settings change, then the publishing of that scan runs again (as after a crash): it still names what ran then.
        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, true, ["size", .. NewOff]);
        var repo = (await h.Get<RepoStore>().GetAsync(h.Ado.RepoId))!;
        var pr = (await h.Get<PrScan.Ado.IAdoClient>().GetPullRequestAsync(h.Ado.RepoId, stored.PrId, default))!;
        await h.Get<ScanPublisher>().PublishAsync(stored, repo, pr, default);
        Assert.Contains(ran, h.Ado.Statuses.Last().Description, StringComparison.Ordinal);
        Assert.Contains($"Checks that ran: {ran}.", h.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);

        // The old secret goes away: the existing row is closed but is not counted as "Fixed" in the summary
        Push(h, "clean", ("src/old.js", Join("const t = 1;", "const n = 2;")));
        await h.ScanAsync();
        var row = Assert.Single(await RowsAsync(h, "secrets"));
        Assert.Equal((FindingState.Fixed, true), (row.State, row.Existing));
        Assert.Contains("Fixed: 0.", h.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_fingerprint_of_an_AI_finding_on_a_line_with_a_secret_is_built_from_the_redacted_line()
    {
        await using var h = await NewAsync(featureFiles: [("src/s.js", Join($"const t = \"{FakeSecrets.GitHub}\";", "run(t);"))]);
        h.Llm.Script = (_, _) => LlmReply.Submit("s", [LlmReply.Finding("medium", "src/s.js", 1, "Token in code", "security")]);
        await h.ScanAsync();
        var ai = Assert.Single(await RowsAsync(h, "ai"));
        var redacted = PrScan.Scanning.Anchoring.NormalizeLine(SecretRedactor.RedactLine($"const t = \"{FakeSecrets.GitHub}\";", int.MaxValue));
        Assert.Equal(PrScan.Scanning.Anchoring.Fingerprint("src/s.js", ai.Category, redacted), ai.Fingerprint);
        Assert.NotEqual(PrScan.Scanning.Anchoring.Fingerprint("src/s.js", ai.Category, $"const t = \"{FakeSecrets.GitHub}\";"), ai.Fingerprint);
    }
}
