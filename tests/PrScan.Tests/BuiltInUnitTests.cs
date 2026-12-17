using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using PrScan.Ai;
using PrScan.Options;
using PrScan.Scanners;
using PrScan.Scanning;

namespace PrScan.Tests;

public class RuleEngineTests
{
    private static readonly RuleCatalog Catalog = new();

    [Fact]
    public void The_embedded_rule_files_are_loaded_and_cover_the_required_areas()
    {
        Assert.True(Catalog.Rules.Count >= 40, $"only {Catalog.Rules.Count} rules");
        foreach (var lang in new[] { "js", "ts", "cs", "py", "dockerfile", "yaml" })
            Assert.Contains(Catalog.Rules, r => r.Languages.Contains(lang));
        Assert.Contains(Catalog.Rules, r => r.Globs.Any(g => g.StartsWith("appsettings", StringComparison.Ordinal)));
        Assert.Contains(Catalog.Rules, r => r.Globs.Any(g => g.Contains("pipelines", StringComparison.Ordinal)));
        Assert.Contains(Catalog.Rules, r => r.Id == "merge-conflict-marker");
        Assert.All(Catalog.Rules, r => Assert.Contains(r.Severity, Severities.All));
    }

    [Fact]
    public void Every_rule_matches_its_own_examples_and_not_its_counterexamples()
    {
        foreach (var r in Catalog.Rules)
        {
            Assert.NotEmpty(r.Matches);
            Assert.NotEmpty(r.NonMatches);
            foreach (var m in r.Matches) Assert.True(r.IsMatch(m), $"{r.Id} should match: {m}");
            foreach (var m in r.NonMatches) Assert.False(r.IsMatch(m), $"{r.Id} should not match: {m}");
            Assert.True(r.Pattern.Options.HasFlag(RegexOptions.NonBacktracking) && r.Pattern.Options.HasFlag(RegexOptions.CultureInvariant), r.Id);
            if (r.Exclude is not null) Assert.True(r.Exclude.Options.HasFlag(RegexOptions.NonBacktracking) && r.Exclude.Options.HasFlag(RegexOptions.CultureInvariant), r.Id);
        }
    }

    private static string PathFor(Rule r) => r switch
    {
        _ when r.Languages.Contains("js") => "src/a.js",
        _ when r.Languages.Contains("cs") => "src/A.cs",
        _ when r.Languages.Contains("py") => "src/a.py",
        _ when r.Languages.Contains("dockerfile") => "Dockerfile",
        _ when r.Languages.Contains("yaml") => "deploy/a.yaml",
        _ when r.Globs.Contains("web*.config") => "web.config",
        _ when r.Globs.Any(g => g.StartsWith("azure-pipelines", StringComparison.Ordinal)) => "azure-pipelines.yml",
        _ => "notes.txt",
    };

    private static List<int> Hits(Rule r, string path, params string[] lines) =>
        [.. Catalog.Evaluate(r.Scanner, path, lines, _ => true, default).Where(h => h.Rule.Id == r.Id).Select(h => h.Line)];

    [Fact]
    public void Examples_are_found_in_a_file_but_not_when_they_sit_in_a_comment()
    {
        foreach (var r in Catalog.Rules)
        {
            var path = PathFor(r);
            foreach (var m in r.Matches.Where(m => r.IsMatch(m)))
            {
                Assert.Equal([1], Hits(r, path, m));
                if (!r.StripComments) continue;
                var style = FileKinds.Style(FileKinds.Language(path));
                string[] commented = style switch
                {
                    CommentStyle.C => ["// " + m, "/* " + m + " */", "var x = 1; // " + m],
                    CommentStyle.Hash => ["# " + m],
                    CommentStyle.Xml => ["<!-- " + m + " -->"],
                    _ => [],
                };
                foreach (var c in commented) Assert.True(Hits(r, path, c).Count == 0, $"{r.Id} fired in a comment: {c}");
                if (style == CommentStyle.C) Assert.Empty(Hits(r, path, "/*", m, "*/"));
            }
        }
    }

    [Fact]
    public void A_url_with_double_slashes_is_not_taken_for_a_comment()
    {
        var code = FileKinds.StripComments(["var u = \"http://a.example.org/x\"; // note"], CommentStyle.C);
        Assert.Contains("http://a.example.org/x", code[0], StringComparison.Ordinal);
        Assert.DoesNotContain("note", code[0], StringComparison.Ordinal);
    }

    [Fact]
    public void A_broken_rule_file_is_refused_with_a_clear_message()
    {
        string One(string pattern = "foo", string extra = "", string sev = "high", string matches = "\"foo\"", string non = "\"bar\"") =>
            $$"""[{"id":"x-rule","title":"t","severity":"{{sev}}","category":"bug","scanner":"code","languages":["js"],"pattern":"{{pattern}}",{{extra}}"message":"m","fix":"f","matches":[{{matches}}],"nonMatches":[{{non}}]}]""";
        RuleCatalog Make(string json) => new([("t.json", json)]);

        Assert.Single(Make(One()).Rules);
        Assert.Contains("should match and does not", Assert.Throws<RuleException>(() => Make(One(matches: "\"nothing\""))).Message);
        Assert.Contains("should not match and does", Assert.Throws<RuleException>(() => Make(One(non: "\"foo\""))).Message);
        Assert.Contains("unknown severity", Assert.Throws<RuleException>(() => Make(One(sev: "urgent"))).Message);
        Assert.Contains("NonBacktracking", Assert.Throws<RuleException>(() => Make(One(pattern: "(?=foo)foo"))).Message);
        Assert.Contains("NonBacktracking", Assert.Throws<RuleException>(() => Make(One(pattern: "(foo)\\\\1"))).Message);
        Assert.Contains("unknown property", Assert.Throws<RuleException>(() => Make(One(extra: "\"colour\":\"red\","))).Message);
        Assert.Contains("used twice", Assert.Throws<RuleException>(() => new RuleCatalog([("a.json", One()), ("b.json", One())])).Message);
        Assert.Throws<RuleException>(() => Make("""[{"id":"x"}]"""));
        Assert.Throws<RuleException>(() => Make("not json"));
    }

    [Fact]
    public void Pathological_lines_are_matched_in_linear_time()
    {
        var evil = new string('a', 200_000) + "!";
        var lines = new[] { "const q = \"SELECT " + new string('x', 150_000) + "\" +", evil, string.Concat(Enumerable.Repeat("\"'`", 60_000)), "eval(" + new string('(', 100_000) };
        var started = System.Diagnostics.Stopwatch.StartNew();
        _ = Catalog.Evaluate("code", "a.js", lines, _ => true, default).ToList();
        _ = Catalog.Evaluate("code", "A.cs", lines, _ => true, default).ToList();
        _ = Catalog.Evaluate("config", "web.config", lines, _ => true, default).ToList();
        foreach (var l in lines) _ = SecretDetectors.Find(l);
        _ = SecretRedactor.Redact(string.Join("\n", lines));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(120), $"took {started.Elapsed}"); // linear time: a backtracking engine would need years
    }
}

public class ReviewRoundTests
{
    private static readonly RuleCatalog Catalog = new();

    private static ScannerFinding F(string sev, int line, string file = "a.js") => new("r", sev, "bug", file, line, "t", "b", null, "l", "b" + line, true);

    [Fact]
    public void A_cap_keeps_the_most_serious_findings_never_drops_high_ones_and_marks_the_file_as_not_fully_scanned()
    {
        List<ScannerFinding> found = [.. Enumerable.Range(1, 60).Select(i => F("medium", i)), F("high", 90), F("critical", 95), F("low", 2)];
        List<Skipped> skipped = [];
        HashSet<string> unscanned = [];
        var kept = FindingCap.Apply("a.js", "code rules", found, 50, skipped, unscanned);
        Assert.Equal(50, kept.Count);
        Assert.Contains(kept, f => f.Severity == "high") ;
        Assert.Contains(kept, f => f.Severity == "critical");
        Assert.DoesNotContain(kept, f => f.Severity == "low");
        Assert.Equal(kept.Select(f => f.Line).Order(), kept.Select(f => f.Line));
        Assert.Contains("a.js", unscanned);
        Assert.Contains("not scanned by the code rules scanner: only the 50 most serious of 63", Assert.Single(skipped).Reason, StringComparison.Ordinal);

        // More serious findings than the limit: all of them stay
        found = [.. Enumerable.Range(1, 70).Select(i => F("high", i)), .. Enumerable.Range(100, 20).Select(i => F("medium", i))];
        kept = FindingCap.Apply("a.js", "x", found, 50, [], []);
        Assert.Equal(70, kept.Count);
        Assert.All(kept, f => Assert.Equal("high", f.Severity));

        // Under the cap nothing changes and nothing is flagged
        unscanned = [];
        Assert.Equal(3, FindingCap.Apply("b.js", "x", [F("low", 1), F("low", 2), F("low", 3)], 50, [], unscanned).Count);
        Assert.Empty(unscanned);

        // Only serious findings, over the cap: nothing is cut, so the file is fully scanned
        List<Skipped> none = [];
        Assert.Equal(70, FindingCap.Apply("c.js", "secrets", [.. Enumerable.Range(1, 70).Select(i => F("high", i))], 50, none, unscanned).Count);
        Assert.Empty(unscanned);
        Assert.Empty(none);

        // Far too many: the scan stops with an error instead of dropping any
        var huge = Enumerable.Range(1, FindingCap.HardLimit + 1).Select(i => F("high", i)).ToList();
        Assert.Contains("more than", Assert.Throws<ScanFailedException>(() => FindingCap.Apply("a.js", "secrets", huge, 50, [], [])).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("src/app.ts", "const password = 'x'", false)]
    [InlineData("src/contest/latest.ts", "const password = 'x'", false)]
    [InlineData("src/db.ts", "postgres://app:x@127.0.0.1:5432/app", true)]
    [InlineData("src/db.ts", "postgres://app:x@localhost/app", true)]
    [InlineData("src/db.ts", "postgres://app:x@localhost.example.com/app", false)]
    [InlineData("appsettings.json", "Server=(localdb)\\mssqllocaldb;Password=x", true)]
    [InlineData("appsettings.json", "Server=db01;Password=x", false)]
    [InlineData("apps/web/tests/m9.mjs", "x", true)]
    [InlineData("src/a.test.ts", "x", true)]
    [InlineData("tests/My.App.Tests/A.cs", "x", true)]
    [InlineData("src/My.App.Tests/A.cs", "x", true)]
    [InlineData(".env.example", "x", true)]
    [InlineData(".env", "x", false)]
    [InlineData("pkg/test_a.py", "x", true)]
    public void Local_and_test_passwords_are_told_apart(string path, string line, bool expected) =>
        Assert.Equal(expected, SecretDetectors.IsLocalOrTest(path, line));

    private static byte[] Utf16(string s, bool bigEndian, bool bom)
    {
        var enc = new System.Text.UnicodeEncoding(bigEndian, bom);
        return [.. (bom ? enc.GetPreamble() : []), .. enc.GetBytes(s)];
    }

    [Fact]
    public void Text_in_utf16_is_decoded_with_or_without_a_byte_order_mark_and_other_binary_data_is_not()
    {
        var text = "<configuration>\r\n  <add key=\"A\" value=\"b\" />\r\n</configuration>\r\n";
        foreach (var (be, bom) in new[] { (false, true), (true, true), (false, false), (true, false) })
        {
            var decoded = TextDecoder.Decode(Utf16(text, be, bom), out var utf16);
            Assert.True(utf16, $"be={be} bom={bom}");
            Assert.Equal(text, decoded);
        }
        Assert.Equal("a;b", TextDecoder.Decode([0xEF, 0xBB, 0xBF, .. "a;b"u8.ToArray()], out var u8) );
        Assert.False(u8);
        Assert.Equal("plain", TextDecoder.Decode("plain"u8.ToArray(), out _));
        // Random bytes, an image header, UTF-32, odd length, lone surrogates, and control characters are not text
        var random = new byte[4000];
        new Random(7).NextBytes(random);
        Assert.Null(TextDecoder.Decode(random, out _));
        Assert.Null(TextDecoder.Decode([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0x0D, 0x49, 0x48, 0x44, 0x52], out _));
        Assert.Null(TextDecoder.Decode([0xFF, 0xFE, 0, 0, 0x61, 0, 0, 0], out _));
        Assert.Null(TextDecoder.Decode([0xFF, 0xFE, 0x61, 0, 0x62], out _));
        Assert.Null(TextDecoder.Decode([0xFF, 0xFE, 0x00, 0xD8, 0x61, 0x00], out _));
        Assert.Null(TextDecoder.Decode([0xFF, 0xFE, .. Enumerable.Range(0, 100).SelectMany(i => new byte[] { (byte)(i % 8), 0 })], out _));
        Assert.True(FileKinds.LooksLikeText("db/seed.sql") && FileKinds.LooksLikeText("x/web.config") && FileKinds.LooksLikeText("a/Strings.resx") && FileKinds.LooksLikeText("run.ps1"));
        Assert.False(FileKinds.LooksLikeText("img/logo.png") || FileKinds.LooksLikeText("lib/a.dll"));
    }

    [Fact]
    public void Common_declarations_with_types_properties_prefixes_and_xml_are_secrets_and_their_look_alikes_are_not()
    {
        // each of these must be one hit; the loop in the other test class also checks redaction
        foreach (var (rule, line) in FakeSecrets.Lines().Skip(18))
            Assert.Single(SecretDetectors.Find(line), h => h.RuleId == rule);
        Assert.Equal("  <Password>[REDACTED:secret-assignment]</Password>", SecretRedactor.Redact($"  <Password>{FakeSecrets.AssignedSecret}</Password>"));
        Assert.Equal("<add value=\"[REDACTED:secret-assignment]\" key=\"DbPassword\" />", SecretRedactor.Redact($"<add value=\"{FakeSecrets.AssignedSecret}\" key=\"DbPassword\" />"));
    }

    [Fact]
    public void Sql_rules_need_sql_evidence_and_leave_parameterized_calls_alone()
    {
        string[] innocent =
        [
            "const hint = `Select a value from ${name}`;", "toast(\"Delete from your list \" + item);", "const t = `Update ${field} set by admin`;",
            "const rows = await sql`SELECT * FROM users WHERE id = ${id}`;", "const r = await prisma.$queryRaw`SELECT * FROM users WHERE id = ${id}`;",
            "await prisma.$executeRaw`DELETE FROM t WHERE id = ${id}`;", "const q = Prisma.sql`DELETE FROM sessions WHERE token = ${token}`;",
        ];
        foreach (var l in innocent) Assert.Empty(Hits("src/a.ts", l));
        string[] csInnocent =
        [
            "var hint = $\"Select a value from {name}\";", "Toast.Show(\"Delete from your list \" + item);", "var t = $\"Update your settings, set {x}\";",
            "var rows = ctx.Users.FromSql($\"SELECT * FROM Users WHERE Id = {id}\");", "var rows = ctx.Users.FromSqlInterpolated($\"SELECT * FROM Users WHERE Id = {id}\");",
            "ctx.Database.ExecuteSql($\"DELETE FROM T WHERE Id = {id}\");", "await ctx.Database.ExecuteSqlInterpolatedAsync($\"UPDATE T SET A = {a}\");",
        ];
        foreach (var l in csInnocent) Assert.Empty(Hits("src/A.cs", l));
        string[] pyInnocent = ["hint = f\"Select a value from {name}\"", "msg = \"Delete from your list \" + item", "title = \"Update %s set by admin\" % who"];
        foreach (var l in pyInnocent) Assert.Empty(Hits("src/a.py", l));

        Assert.Equal(["js-sql-concat"], Hits("src/a.ts", "const sql = \"select * from users where id = \" + id;"));
        Assert.Equal(["js-sql-concat"], Hits("src/a.ts", "db.query(\"SELECT * FROM users WHERE id = \" + id);"));
        Assert.Equal(["cs-sql-concat"], Hits("src/A.cs", "var q = ctx.Users.FromSqlRaw($\"SELECT * FROM Users WHERE Id = {id}\");"));
        Assert.Equal(["cs-sql-concat"], Hits("src/A.cs", "cmd.CommandText = \"select * from users where id = \" + id;"));
        Assert.Equal(["py-sql-concat"], Hits("src/a.py", "cur.execute(f\"SELECT * FROM t WHERE id = {user_id}\")"));
        Assert.Equal(["py-sql-concat"], Hits("src/a.py", "cur.execute(\"select * from t where id = \" + str(i))"));
    }

    private static List<string> Hits(string path, string line) =>
        [.. Catalog.Evaluate("code", path, [line], _ => true, default).Select(h => h.Rule.Id)];

    [Fact]
    public void High_rules_are_the_ones_that_are_nearly_always_a_real_problem()
    {
        var high = Catalog.Rules.Where(r => r.Severity is "high" or "critical").Select(r => r.Id).Order().ToList();
        // Rules that fire on common, harmless code are at most medium
        string[] medium = ["py-unsafe-deserialization", "py-command-execution", "py-eval-exec", "docker-curl-pipe-shell", "k8s-privileged", "pipeline-script-download-run", "cs-type-name-handling"];
        foreach (var id in medium) Assert.DoesNotContain(id, high);
        Assert.Empty(Hits("src/a.js", "const out = exec(query);"));
        Assert.Empty(Hits("src/a.py", "checker.run(strict=True, verify=False)"));
        Assert.Empty(Hits("src/A.cs", "Process.Start(\"cmd.exe\", args);"));
        Assert.Empty(Catalog.Evaluate("code", "docs/guide.md", ["<<<<<<< HEAD"], _ => true, default));
        Assert.Single(Catalog.Evaluate("code", "src/a.js", ["<<<<<<< HEAD"], _ => true, default));
    }
}

public class SecretDetectionTests
{
    [Fact]
    public void Every_known_format_is_found_with_its_rule_and_the_value_is_not_in_the_redacted_line()
    {
        foreach (var (rule, line) in FakeSecrets.Lines())
        {
            var hits = SecretDetectors.Find(line);
            Assert.True(hits.Any(h => h.RuleId == rule), $"{rule} not found in: {line} (found {string.Join(",", hits.Select(h => h.RuleId))})");
            var redacted = SecretRedactor.Redact(line);
            Assert.Contains($"[REDACTED:{rule}]", redacted, StringComparison.Ordinal);
            foreach (var h in hits) Assert.DoesNotContain(h.Value, redacted, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Placeholders_and_references_are_not_secrets()
    {
        foreach (var line in FakeSecrets.NotSecrets)
        {
            Assert.True(SecretDetectors.Find(line).Count == 0, $"false alarm: {line} -> {string.Join(",", SecretDetectors.Find(line).Select(h => h.RuleId))}");
            Assert.Equal(line, SecretRedactor.Redact(line));
        }
    }

    [Fact]
    public void Two_values_on_one_line_are_two_hits_with_the_same_or_different_rules()
    {
        var hits = SecretDetectors.Find($"const a = \"{FakeSecrets.GitHub}\", b = \"{FakeSecrets.AwsKey}\";");
        Assert.Equal(["github-token", "aws-access-key"], hits.Select(h => h.RuleId));
        Assert.Equal(2, SecretDetectors.Find($"{FakeSecrets.GitHub} {FakeSecrets.GitHub2}").Count);
    }

    [Fact]
    public void A_private_key_is_redacted_line_by_line_and_the_line_count_never_changes()
    {
        var text = "one\n" + FakeSecrets.PrivateKeyBlock() + "\nlast";
        var red = SecretRedactor.Redact(text);
        Assert.Equal(text.Split('\n').Length, red.Split('\n').Length);
        Assert.Equal("one", red.Split('\n')[0]);
        Assert.Equal("last", red.Split('\n')[^1]);
        for (var i = 0; i < 4; i++) Assert.DoesNotContain(FakeSecrets.KeyLine(i), red, StringComparison.Ordinal);
        Assert.DoesNotContain("BEGIN", red, StringComparison.Ordinal);
        Assert.All(red.Split('\n')[1..^1], l => Assert.Equal("[REDACTED:private-key]", l));
    }

    [Fact]
    public void A_part_of_a_private_key_is_redacted_even_without_its_header_and_with_tool_prefixes()
    {
        var all = FakeSecrets.PrivateKeyBlock(6).Split('\n'); // header, 6 body lines, footer
        string ReadFile(int from, int to) => string.Join("\n", Enumerable.Range(from, to - from + 1).Select(i => $"{i + 10}: {all[i - 1]}"));

        // only the middle of the key
        var middle = SecretRedactor.Redact(ReadFile(3, 5));
        for (var i = 1; i <= 5; i++) Assert.DoesNotContain(FakeSecrets.KeyLine(i), middle, StringComparison.Ordinal);
        Assert.Equal(3, middle.Split('\n').Length);
        Assert.StartsWith("13: ", middle, StringComparison.Ordinal);
        // the start without the end
        var head = SecretRedactor.Redact(ReadFile(1, 4));
        for (var i = 0; i < 3; i++) Assert.DoesNotContain(FakeSecrets.KeyLine(i), head, StringComparison.Ordinal);
        // the end without the start
        var tail = SecretRedactor.Redact(ReadFile(5, 8));
        for (var i = 3; i < 6; i++) Assert.DoesNotContain(FakeSecrets.KeyLine(i), tail, StringComparison.Ordinal);
        // a single line of a search result
        var single = SecretRedactor.Redact($"keys/id.pem:4: {FakeSecrets.KeyLine(2)}");
        Assert.DoesNotContain(FakeSecrets.KeyLine(2), single, StringComparison.Ordinal);
        Assert.StartsWith("keys/id.pem:4: ", single, StringComparison.Ordinal);
        // in a rendered diff
        var diff = SecretRedactor.Redact($"    12 + {FakeSecrets.KeyLine(1)}\n    13 + {FakeSecrets.KeyLine(2)}");
        Assert.DoesNotContain(FakeSecrets.KeyLine(1), diff, StringComparison.Ordinal);
        Assert.StartsWith("    12 + ", diff, StringComparison.Ordinal);
        // a JSON file with the key on one line, and a search result that was cut inside the key
        var json = SecretRedactor.Redact($"{{\"private_key\": \"{FakeSecrets.PrivateKeyHeader}\\n{FakeSecrets.KeyLine(1)}\\n{FakeSecrets.PrivateKeyFooter}\\n\"}}");
        Assert.DoesNotContain(FakeSecrets.KeyLine(1), json, StringComparison.Ordinal);
        var cut = SecretRedactor.Redact($"a.json:1: {{\"private_key\": \"{FakeSecrets.PrivateKeyHeader}\\n{FakeSecrets.KeyLine(1)}");
        Assert.DoesNotContain(FakeSecrets.KeyLine(1), cut, StringComparison.Ordinal);
    }

    [Fact]
    public void A_search_result_that_cuts_a_token_still_hides_it()
    {
        var cut = (FakeSecrets.Jwt[..(FakeSecrets.Jwt.LastIndexOf('.') + 4)]);
        var red = SecretRedactor.Redact($"src/a.js:3: const t = \"{cut}");
        Assert.Contains("[REDACTED:jwt]", red, StringComparison.Ordinal);
        Assert.DoesNotContain(cut[..40], red, StringComparison.Ordinal);
    }

    [Fact]
    public void The_key_file_is_created_once_for_the_owner_only_and_the_hmac_is_stable_and_value_specific()
    {
        var dir = Path.Combine(Path.GetTempPath(), "prscan-key-" + Guid.NewGuid().ToString("N"));
        try
        {
            var options = Microsoft.Extensions.Options.Options.Create(new PrScanOptions { DataDirectory = dir });
            var a = new ScannerKey(options);
            var h1 = a.Hmac("value-one");
            var b = new ScannerKey(options); // a second process reads the same file
            Assert.Equal(h1, b.Hmac("value-one"));
            Assert.NotEqual(h1, b.Hmac("value-two"));
            Assert.DoesNotContain("value-one", h1, StringComparison.Ordinal);
            var file = Path.Combine(dir, "scanner-hmac.key");
            Assert.Equal(32, new FileInfo(file).Length);
            if (!OperatingSystem.IsWindows()) Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
        }
        finally { try { Directory.Delete(dir, true); } catch (IOException) { } }
    }

    [Fact]
    public void Built_in_identity_is_stable_numbers_repeats_and_keeps_existing_problems_apart()
    {
        ScannerFinding F(string rule, int line, string basis, bool existing = false) =>
            new(rule, "high", "security", "a.cs", line, "t", "b", null, "l", basis, true, existing);
        var first = BuiltInIdentity.Assign("code", [F("r1", 9, "x"), F("r1", 3, "x"), F("r2", 3, "x"), F("r1", 5, "y"), F("r1", 4, "x", existing: true)]);
        var again = BuiltInIdentity.Assign("code", [F("r1", 5, "y"), F("r1", 3, "x"), F("r1", 4, "x", existing: true), F("r1", 9, "x"), F("r2", 3, "x")]);
        Assert.Equal(first.Select(f => f.Fingerprint), again.Select(f => f.Fingerprint));
        Assert.Equal(first.Count, first.Select(f => f.Fingerprint).Distinct().Count());
        Assert.NotEqual(BuiltInIdentity.Fingerprint("code", "r1", "a.cs", "x"), BuiltInIdentity.Fingerprint("secrets", "r1", "a.cs", "x"));
    }

    [Fact]
    public void Scanner_options_have_the_documented_defaults_and_are_validated()
    {
        var o = new PrScanOptions();
        Assert.Equal(60, o.Scan.ScannerTimeoutSeconds);
        var v = new PrScanOptionsValidator();
        o.Scan.ScannerTimeoutSeconds = 0;
        var result = v.Validate(null, o);
        Assert.Contains(result.Failures ?? [], f => f.Contains("ScannerTimeoutSeconds", StringComparison.Ordinal));
    }

    [Fact]
    public void Redacting_a_diff_sized_text_is_fast_and_changes_nothing_when_there_is_no_secret()
    {
        var text = string.Join("\n", Enumerable.Range(0, 40_000).Select(i => $"{i,6} + var value{i} = Compute(items, {i}) + \"label {i}\"; // keeps this line about 70 chars"));
        var started = System.Diagnostics.Stopwatch.StartNew();
        Assert.Same(text, SecretRedactor.Redact(text));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(120), $"took {started.Elapsed}");
    }

    [Fact]
    public async Task The_registry_only_hands_out_redacting_providers()
    {
        await using var h = await Harness.CreateAsync();
        h.Llm.Script = (_, _) => LlmReply.Text("ok");
        var provider = h.Get<IProviderRegistry>().Resolve(null);
        Assert.IsType<RedactingProvider>(provider);
        var session = provider.Start("system " + FakeSecrets.GitHub, []);
        await session.SendAsync($"title {FakeSecrets.AwsKey}\n{FakeSecrets.PrivateKeyBlock()}", default);
        await session.SendAsync([new LlmToolResult("c1", $"1: token = \"{FakeSecrets.GitHub2}\"", false)], default);
        foreach (var body in h.Llm.Bodies)
        {
            foreach (var s in FakeSecrets.Lines().Select(x => x.Line).Concat([FakeSecrets.GitHub, FakeSecrets.GitHub2, FakeSecrets.AwsKey, FakeSecrets.KeyLine(1)]))
                Assert.DoesNotContain(s, body, StringComparison.Ordinal);
        }
        Assert.Contains("[REDACTED:aws-access-key]", h.Llm.Decoded(0), StringComparison.Ordinal);
        Assert.Contains("[REDACTED:github-token]", string.Join("\n", JsonNode.Parse(h.Llm.Bodies[1])!["messages"]!.AsArray().Select(m => m!["content"]?.ToString())), StringComparison.Ordinal);
    }
}
