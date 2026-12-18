using System.Text;
using Microsoft.Extensions.DependencyInjection;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Scanners;
using PrScan.Scanning;

namespace PrScan.Tests;

public sealed class RulesFileTests
{
    private const string SqlFile = "class Q { string F(int id) { return \"SELECT * FROM t WHERE id=\" + id; } }\n";
    private const string RulesPath = ".prscan/rules.json";

    private static string App(int n) => $"using System;\n\nclass App\n{{\n    static void Main()\n    {{\n        Console.WriteLine(\"hi {n}\");\n    }}\n}}\n";

    /// <summary>Base branch holds baseFiles (maybe a rules file); the PR adds featureFiles.</summary>
    private static async Task<Harness> NewAsync((string, string)[]? baseFiles = null, (string, string)[]? featureFiles = null)
    {
        var h = await Harness.CreateAsync(standardRepo: false, builtIn: true);
        h.MainSha = h.Git.Commit("base", [("src/app.cs", App(1)), ("README.md", "# readme\n"), .. (baseFiles ?? []).Select(f => (f.Item1, (string?)f.Item2))]);
        h.Git.Run("checkout", "-q", "-b", "feature");
        h.FeatureSha = h.Git.Commit("feature", [("src/app.cs", App(2)), .. (featureFiles ?? []).Select(f => (f.Item1, (string?)f.Item2))]);
        h.Git.Run("checkout", "-q", "main");
        h.Ado.SourceCommit = h.FeatureSha;
        h.Ado.TargetCommit = h.MainSha;
        var id = 20;
        foreach (var f in featureFiles ?? []) h.Ado.Changes["/" + f.Item1] = id++;
        h.Llm.Script = (_, _) => LlmReply.Submit("ok", []);
        await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, false, BuiltInFlowTests.NewOff);
        return h;
    }

    private static RulesFile Ok(string json)
    {
        var r = RulesFile.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(r.Error);
        return r.Rules!;
    }

    private static string Bad(string json, string? contains = null)
    {
        var r = RulesFile.Parse(Encoding.UTF8.GetBytes(json));
        Assert.Null(r.Rules);
        Assert.NotNull(r.Error);
        if (contains is not null) Assert.Contains(contains, r.Error, StringComparison.Ordinal);
        return r.Error!;
    }

    [Fact]
    public void A_valid_file_with_comments_trailing_commas_and_any_casing_is_read()
    {
        var r = Ok("""
            {
              // what we do not want to scan
              "IgnorePaths": ["docs/**", "*.gen.cs",],
              "disabledrules": ["cs-sql-concat"],
              "Severity": { "cs-weak-crypto": "HIGH", },
              "aiInstructions": "Focus on tenant isolation.",
              "somethingNew": { "x": 1 },
            }
            """);
        Assert.Equal(["docs/**", "*.gen.cs"], r.IgnorePaths);
        Assert.Contains("CS-SQL-CONCAT", r.DisabledRules);
        Assert.Equal("high", r.Severity["cs-weak-crypto"]);
        Assert.Equal("Focus on tenant isolation.", r.AiInstructions);
    }

    [Fact]
    public void An_empty_object_and_a_byte_order_mark_are_fine()
    {
        Assert.Empty(Ok("{}").IgnorePaths);
        var r = RulesFile.Parse([0xEF, 0xBB, 0xBF, .. "{\"ignorePaths\":[\"a/**\"]}"u8.ToArray()]);
        Assert.Null(r.Error);
    }

    [Fact]
    public void Unknown_fields_are_ignored()
    {
        var r = Ok("""{ "gate": "low", "provider": "x", "disabledScanners": ["secrets"] }""");
        Assert.Empty(r.DisabledRules);
        Assert.Empty(r.IgnorePaths);
    }

    [Fact]
    public void A_file_over_64_KB_is_refused_without_reading_it()
    {
        var big = RulesFile.Parse(Encoding.UTF8.GetBytes("{\"aiInstructions\":\"" + new string('a', RulesFile.MaxBytes) + "\"}"));
        Assert.Null(big.Rules);
        Assert.Contains("64 KB", big.Error, StringComparison.Ordinal);
        Assert.NotNull(RulesFile.Parse(Encoding.UTF8.GetBytes("{\"aiInstructions\":\"" + new string('a', 4000) + "\"}")).Rules);
    }

    [Theory]
    [InlineData("{ not json")]
    [InlineData("")]
    [InlineData("[1,2]")]
    [InlineData("{\"ignorePaths\": \"docs/**\"}")]
    [InlineData("{\"ignorePaths\": [1]}")]
    [InlineData("{\"disabledRules\": {\"a\":1}}")]
    [InlineData("{\"severity\": [\"high\"]}")]
    [InlineData("{\"aiInstructions\": 5}")]
    public void Bad_json_or_wrong_types_give_a_message_and_no_exception(string json) => Bad(json);

    [Fact]
    public void A_bad_JSON_message_names_the_line()
    {
        Bad("{\n  \"ignorePaths\": [\n    ,\n  ]\n}", "line 3");
    }

    [Theory]
    [InlineData("critical")]
    [InlineData("High")]
    public void Severity_values_are_case_insensitive(string value) => Assert.Single(Ok($"{{\"severity\":{{\"r1\":\"{value}\"}}}}").Severity);

    [Theory]
    [InlineData("urgent")]
    [InlineData("")]
    [InlineData("info")]
    public void A_severity_outside_the_four_levels_is_refused(string value) => Bad($"{{\"severity\":{{\"r1\":\"{value}\"}}}}", "critical, high, medium, low");

    [Theory]
    [InlineData("")]
    [InlineData("/etc/**")]
    [InlineData("!docs/**")]
    [InlineData("a/[bc].cs")]
    [InlineData("a/{b,c}.cs")]
    [InlineData("a\\\\b.cs")]
    [InlineData("../x")]
    public void A_bad_glob_is_refused(string glob) => Bad($"{{\"ignorePaths\":[\"{glob}\"]}}", "ignorePaths");

    [Fact]
    public void Rule_ids_and_the_ai_text_are_bounded()
    {
        Bad("{\"disabledRules\":[\"has space\"]}", "rule id");
        Bad("{\"disabledRules\":[\"" + new string('x', 101) + "\"]}", "rule id");
        Bad("{\"aiInstructions\":\"" + new string('a', RulesFile.MaxAiInstructionBytes + 1) + "\"}", "aiInstructions");
        Assert.NotNull(RulesFile.Parse(Encoding.UTF8.GetBytes("{\"aiInstructions\":\"" + new string('a', RulesFile.MaxAiInstructionBytes) + "\"}")).Rules);
        Bad("{\"ignorePaths\":[" + string.Join(',', Enumerable.Range(0, RulesFile.MaxEntries + 1).Select(i => $"\"d{i}/**\"")) + "]}", "more than");
    }

    [Fact]
    public void Control_characters_are_removed_from_the_ai_text()
    {
        var r = Ok("{\"aiInstructions\":\"a\\u0000b\\u001bc\\nd\"}");
        Assert.Equal("abc\nd", r.AiInstructions);
    }

    [Fact]
    public async Task The_file_is_read_from_the_target_commit_never_from_the_PR()
    {
        // The PR adds a rules file that disables the rule it breaks; the target has no file, so the finding stays.
        await using var h = await NewAsync(featureFiles: [("src/q.cs", SqlFile), (RulesPath, "{\"disabledRules\":[\"cs-sql-concat\"],\"ignorePaths\":[\"src/**\"]}")]);
        var scan = await h.ScanAsync();
        var code = Assert.Single(await h.Findings(), r => r.Source == "code");
        Assert.Equal("cs-sql-concat", code.RuleId);
        Assert.Equal("none", scan.RulesFileStatus);
        Assert.Contains(scan.InfoList, i => i.Contains("takes effect after", StringComparison.Ordinal));
        Assert.Empty(scan.WarningList);
        Assert.Contains("takes effect after", string.Join("\n", h.Ado.SummaryThreads().Select(t => t.ToJsonString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rule_disabled_on_the_target_branch_drops_its_finding_and_the_status_names_the_commit()
    {
        await using var h = await NewAsync(baseFiles: [(RulesPath, "{\"disabledRules\":[\"cs-sql-concat\"]}")], featureFiles: [("src/q.cs", SqlFile)]);
        var scan = await h.ScanAsync();
        Assert.DoesNotContain(await h.Findings(), r => r.Source == "code");
        Assert.Equal($"applied (target commit {h.MainSha[..8]})", scan.RulesFileStatus);
        Assert.Empty(scan.InfoList);
    }

    [Fact]
    public async Task A_severity_override_changes_the_finding_and_the_gate_follows()
    {
        await using var h = await NewAsync(baseFiles: [(RulesPath, "{\"severity\":{\"cs-sql-concat\":\"low\"}}")], featureFiles: [("src/q.cs", SqlFile)]);
        var scan = await h.ScanAsync();
        var code = Assert.Single(await h.Findings(), r => r.Source == "code");
        Assert.Equal("low", code.Severity);
        Assert.Equal("passed", scan.Status.Replace("succeeded", "passed"));
    }

    [Fact]
    public async Task Secrets_cannot_be_disabled_or_lowered_but_can_be_raised()
    {
        var rules = "{\"disabledRules\":[\"github-token\",\"secret-assignment\"],\"severity\":{\"github-token\":\"low\"}}";
        await using var h = await NewAsync(baseFiles: [(RulesPath, rules)], featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        var scan = await h.ScanAsync();
        var secret = Assert.Single(await h.Findings(), r => r.Source == "secrets");
        Assert.Equal(("github-token", "high"), (secret.RuleId, secret.Severity));
        Assert.Equal("failed", scan.Status);

        await using var up = await NewAsync(baseFiles: [(RulesPath, "{\"severity\":{\"github-token\":\"critical\"}}")], featureFiles: [("src/s.js", $"const t = \"{FakeSecrets.GitHub}\";\n")]);
        await up.ScanAsync();
        Assert.Equal("critical", Assert.Single(await up.Findings(), r => r.Source == "secrets").Severity);
    }

    [Fact]
    public void The_apply_step_guards_secrets_by_scanner_and_by_prefix()
    {
        var r = Ok("{\"disabledRules\":[\"secret.x\",\"github-token\",\"other\"],\"severity\":{\"secret.x\":\"low\",\"github-token\":\"low\",\"other\":\"low\"}}");
        ScannerFinding F(string rule) => new(rule, "high", "security", "a", 1, "t", "b", null, "l", "b", true);
        var kept = r.Apply("secrets", [F("secret.x"), F("github-token"), F("other")]);
        Assert.Equal(3, kept.Count);
        Assert.All(kept, f => Assert.Equal("high", f.Severity)); // everything the secrets scanner reports is guarded
        var code = r.Apply("code", [F("secret.x"), F("other"), F("keep")]);
        Assert.Equal(["secret.x", "keep"], code.Select(f => f.RuleId)); // "other" is disabled for a code rule
        Assert.Equal("high", code[0].Severity); // secret.* is guarded whatever scanner reports it
    }

    [Fact]
    public async Task ignorePaths_skip_files_for_the_rules_and_the_model()
    {
        await using var h = await NewAsync(baseFiles: [(RulesPath, "{\"ignorePaths\":[\"gen/**\"]}")],
            featureFiles: [("gen/q.cs", SqlFile), ("src/q2.cs", "class Q2 { string F(int id) { return \"SELECT * FROM u WHERE id=\" + id; } }\n")]);
        h.Llm.Script = (_, _) => LlmReply.Submit("ok", []);
        var scan = await h.ScanAsync();
        var rows = (await h.Findings()).Where(r => r.Source == "code").ToList();
        Assert.Equal(["src/q2.cs"], rows.Select(r => r.File));
        var skipped = await h.Get<ScanStore>().SkippedAsync(scan.Id);
        Assert.Contains(skipped, s => s.Path == "gen/q.cs" && s.Reason.Contains("gen/**", StringComparison.Ordinal));
        var prompts = string.Join("\n", Enumerable.Range(0, h.Llm.Calls).Select(h.Llm.Decoded));
        Assert.Contains("### src/q2.cs", prompts, StringComparison.Ordinal);
        Assert.DoesNotContain("### gen/q.cs", prompts, StringComparison.Ordinal);
    }

    [Fact]
    public async Task aiInstructions_reach_the_prompt_inside_the_delimited_data_section_and_not_the_system_text()
    {
        const string text = "Pay extra attention to tenant isolation in every query.";
        await using var h = await NewAsync(baseFiles: [(RulesPath, "{\"aiInstructions\":\"" + text + "\"}")], featureFiles: [("src/q.cs", SqlFile)]);
        await h.ScanAsync();
        Assert.True(h.Llm.Calls > 0);
        var prompt = h.Llm.Decoded(0);
        var open = prompt.LastIndexOf("<<<PRDATA-", StringComparison.Ordinal);
        var at = prompt.IndexOf(text, StringComparison.Ordinal);
        var close = prompt.LastIndexOf("<<<END-PRDATA-", StringComparison.Ordinal);
        Assert.True(open >= 0 && open < at && at < close, prompt);
        Assert.Contains("Repository review guidance", prompt, StringComparison.Ordinal);
        Assert.Contains("target branch", prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(text, Prompts.System(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_invalid_file_means_no_file_rules_and_a_warning_in_the_summary_and_the_scan()
    {
        await using var h = await NewAsync(baseFiles: [(RulesPath, "{ \"disabledRules\": [\"cs-sql-concat\"], ")], featureFiles: [("src/q.cs", SqlFile)]);
        var scan = await h.ScanAsync();
        Assert.Single(await h.Findings(), r => r.Source == "code"); // not disabled
        Assert.StartsWith("invalid: the file is not valid JSON", scan.RulesFileStatus, StringComparison.Ordinal);
        Assert.Contains(scan.WarningList, w => w.Contains("rules file", StringComparison.OrdinalIgnoreCase) && w.Contains("ran without it", StringComparison.Ordinal));
        Assert.Contains("ran without it", string.Join("\n", h.Ado.SummaryThreads().Select(t => t.ToJsonString())), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_rules_file_over_64_KB_on_the_target_is_invalid_not_an_error()
    {
        var big = "{\"aiInstructions\":\"" + new string('a', RulesFile.MaxBytes + 10) + "\"}";
        await using var h = await NewAsync(baseFiles: [(RulesPath, big)], featureFiles: [("src/q.cs", SqlFile)]);
        var scan = await h.ScanAsync();
        Assert.StartsWith("invalid: the file is larger than 64 KB", scan.RulesFileStatus, StringComparison.Ordinal);
        Assert.Single(await h.Findings(), r => r.Source == "code");
    }

    [Fact]
    public async Task The_report_page_shows_applied_none_and_invalid()
    {
        await using var f = await PagesFixture.CreateAsync();
        var rid = f.H.Ado.RepoId;
        var s = f.As(Roles.Viewer);
        var n = 0;
        foreach (var (line, expected) in new[]
        {
            (RulesStatus.Applied(new string('c', 40)), "Rules file: applied (target commit cccccccc)"),
            (RulesStatus.None, "Rules file: none"),
            (RulesStatus.Invalid("the file is not valid JSON (line 2)"), "Rules file: invalid: the file is not valid JSON (line 2)"),
        })
        {
            var id = await f.AddScanAsync(rid, 71 + n++, "Rules", ScanStatus.Succeeded, []);
            await f.Get<ScanStore>().SetWarningsAsync(id, [line]);
            Assert.Contains(expected, (await s.GetBodyAsync($"/scans/{id}")).Body, StringComparison.Ordinal);
        }
    }
}
