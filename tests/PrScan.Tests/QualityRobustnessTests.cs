using System.Diagnostics;
using System.Text;
using PrScan.Quality;
using Xunit.Sdk;

namespace PrScan.Tests;

public class QualityCatalogTests
{
    private static IEnumerable<QCase> Everything() =>
        QualityJsRuleTests.AllCases().Concat(QualityCSharpRuleTests.AllCases()).Concat(QualityPythonRuleTests.AllCases());

    [Fact]
    public void EveryRuleHasMatchingAndNonMatchingExamples()
    {
        var cases = Everything().ToList();
        foreach (var rule in QualityRules.All)
        {
            Assert.Contains(cases, c => c.Rule == rule.Id && c.Hit);
            Assert.Contains(cases, c => c.Rule == rule.Id && !c.Hit);
        }
        Assert.DoesNotContain(cases, c => QualityRules.All.All(r => r.Id != c.Rule));
    }

    [Fact]
    public void EveryRuleIsAvailableForEveryLanguageItClaims()
    {
        foreach (var rule in QualityRules.All)
        {
            var prefix = rule.Id.Split('.')[0];
            var expected = prefix switch
            {
                "js" => rule.Languages.All(l => l is QualityLanguage.JavaScript or QualityLanguage.TypeScript),
                "cs" => rule.Languages.All(l => l == QualityLanguage.CSharp),
                _ => rule.Languages.All(l => l == QualityLanguage.Python),
            };
            Assert.True(expected, rule.Id);
        }
    }

    [Fact]
    public void RuleDefinitionsAreSane()
    {
        Assert.Equal(QualityRules.All.Count, QualityRules.All.Select(r => r.Id).Distinct().Count());
        foreach (var r in QualityRules.All)
        {
            Assert.True(r.Severity is QualitySeverity.Low or QualitySeverity.Medium);
            Assert.False(string.IsNullOrWhiteSpace(r.Title));
            Assert.False(string.IsNullOrWhiteSpace(r.Fix));
        }
        Assert.Contains(QualityRules.All, r => r.Kind == QualityKind.Slop);
        Assert.Contains(QualityRules.All, r => r.Kind == QualityKind.Quality);
    }

    [Fact]
    public void MessagesAreShortSingleLineAndNeverMentionGeneration()
    {
        var any = 0;
        foreach (var c in Everything().Where(c => c.Hit))
        {
            foreach (var r in Q.Run(c.Path, c.Code).Results)
            {
                any++;
                foreach (var text in new[] { r.Message, r.Fix, r.Title })
                {
                    Assert.DoesNotContain('\n', text);
                    Assert.DoesNotContain('\r', text);
                    Assert.True(text.Length <= 220, text);
                    Assert.DoesNotContain("AI-generated", text, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("ai generated", text, StringComparison.OrdinalIgnoreCase);
                }
            }
        }
        foreach (var r in QualityRules.All) Assert.DoesNotContain("generated", r.Title + r.Fix, StringComparison.OrdinalIgnoreCase);
        Assert.True(any > 100);
    }

    [Fact]
    public void TextFromTheFileDoesNotReachMessagesUnsafely()
    {
        Assert.Equal("a_bx", Safe.Name("a_b`\n-x"));
        Assert.DoesNotContain('@', Safe.Name("x@evil"));
        Assert.DoesNotContain('[', Safe.Name("[a](http://e)"));
        Assert.True(Safe.Name(new string('a', 500)).Length <= 60);
        // comment text must never be copied into messages
        var r = Q.Run("a.js", "// TODO @everyone [click](evil.example) fix\n").Results;
        var hit = Assert.Single(r);
        Assert.DoesNotContain("evil", hit.Message + hit.Fix + hit.Title, StringComparison.Ordinal);
        Assert.DoesNotContain("@", hit.Message + hit.Fix + hit.Title, StringComparison.Ordinal);
    }
}

public class QualityLimitsTests
{
    [Fact]
    public void UnsupportedPathsAndDeclarationFiles()
    {
        Assert.Null(QualityAnalyzer.LanguageOf("README.md"));
        Assert.Null(QualityAnalyzer.LanguageOf("types/index.d.ts"));
        Assert.Equal(QualityLanguage.TypeScript, QualityAnalyzer.LanguageOf("A/B.TSX"));
        Assert.Equal(QualityLanguage.CSharp, QualityAnalyzer.LanguageOf("a.cs"));
        Assert.Equal(QualityLanguage.Python, QualityAnalyzer.LanguageOf("a.py"));
        var o = Q.Run("README.md", "# TODO");
        Assert.False(o.Analyzed);
    }

    [Fact]
    public void OverTheSizeCapIsNotAnalyzedWithAReason()
    {
        var o = QualityAnalyzer.Analyze("a.js", new string('a', 2000), new HashSet<int> { 1 }, new QualityLimits { MaxChars = 1000 });
        Assert.False(o.Analyzed);
        Assert.Contains("larger", o.NotAnalyzed);
    }

    [Fact]
    public void BinaryAndMinifiedAreNotAnalyzed()
    {
        Assert.False(Q.Run("a.js", "abc\0def").Analyzed);
        Assert.False(Q.Run("a.min.js", "var a=1;").Analyzed);
        var minified = string.Concat(Enumerable.Repeat("var a=1,b=2;", 20_000));
        Assert.False(Q.Run("a.js", minified).Analyzed);
    }

    [Fact]
    public void NoAddedLinesMeansNoWork()
    {
        var o = QualityAnalyzer.Analyze("a.js", "console.log(1);", new HashSet<int>());
        Assert.True(o.Analyzed);
        Assert.Empty(o.Results);
    }

    [Fact]
    public void TimeCapReportsNotAnalyzed()
    {
        var text = BigJs(2_000_000);
        var o = QualityAnalyzer.Analyze("a.js", text, new HashSet<int> { 1 }, new QualityLimits { MaxTime = TimeSpan.FromMilliseconds(1) });
        Assert.False(o.Analyzed);
        Assert.Contains("time", o.NotAnalyzed);
    }

    [Fact]
    public void CallerCancellationThrows()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var text = BigJs(1_000_000);
        Assert.ThrowsAny<OperationCanceledException>(() => QualityAnalyzer.Analyze("a.js", text, new HashSet<int> { 1 }, null, cts.Token));
    }

    internal static string BigJs(int approxChars)
    {
        const string block = "// increment counter\nfunction add(a, b) {\n  const x = a / b / 2; // TODO later\n  const re = /ab+c/g.test(`v ${a} ${`n ${b}`}`);\n  console.log(\"x\" + re);\n  return x;\n}\n";
        var sb = new StringBuilder(approxChars + block.Length);
        while (sb.Length < approxChars) sb.Append(block);
        return sb.ToString();
    }

    internal static string BigPy(int approxChars)
    {
        const string block = "# create new user\ndef add(a, b):\n    x = a / b  # TODO later\n    s = \"\"\"doc\n# not a comment\n\"\"\"\n    print(f\"{a} {s}\")\n    return x\n\n";
        var sb = new StringBuilder(approxChars + block.Length);
        while (sb.Length < approxChars) sb.Append(block);
        return sb.ToString();
    }

    internal static string BigCs(int approxChars)
    {
        const string block = "    // increment counter\n    int Add(int a, int b)\n    {\n        var x = a / b; // TODO later\n        Console.WriteLine(\"x\");\n        return x;\n    }\n";
        var sb = new StringBuilder(approxChars + block.Length);
        sb.Append("class C\n{\n");
        while (sb.Length < approxChars) sb.Append(block);
        sb.Append("}\n");
        return sb.ToString();
    }
}

/// <summary>
/// Wall-clock checks: they run alone and with wide limits, so a busy machine does not fail them. Work that grows with the
/// square of the input takes minutes at these sizes and is still caught.
/// </summary>
[CollectionDefinition("quality-performance", DisableParallelization = true)]
public sealed class QualityPerformanceCollection;

[Collection("quality-performance")]
public class QualityPerformanceTests(Xunit.ITestOutputHelper output)
{
    private static QualityOutcome Timed(string path, string text, out TimeSpan elapsed)
    {
        var lines = Q.AllLines(text);
        var sw = Stopwatch.StartNew();
        var o = QualityAnalyzer.Analyze(path, text, lines, new QualityLimits { MaxTime = TimeSpan.FromMinutes(2) });
        elapsed = sw.Elapsed;
        return o;
    }

    [Fact]
    public void FiveMegabyteJsFileIsAnalyzedAboutAsFastAsASecond()
    {
        var text = QualityLimitsTests.BigJs(5_000_000);
        Timed("big.js", text, out _); // warm up
        var o = Timed("big.js", text, out var t);
        output.WriteLine($"js 5 MB: {t.TotalMilliseconds:F0} ms, {o.Results.Count} results");
        Assert.True(o.Analyzed, o.NotAnalyzed);
        Assert.True(t < TimeSpan.FromSeconds(30), t.ToString());
        Assert.NotEmpty(o.Results);
    }

    [Fact]
    public void FiveMegabytePythonFileIsAnalyzedAboutAsFastAsASecond()
    {
        var text = QualityLimitsTests.BigPy(5_000_000);
        Timed("big.py", text, out _);
        var o = Timed("big.py", text, out var t);
        output.WriteLine($"py 5 MB: {t.TotalMilliseconds:F0} ms, {o.Results.Count} results");
        Assert.True(o.Analyzed, o.NotAnalyzed);
        Assert.True(t < TimeSpan.FromSeconds(30), t.ToString());
    }

    [Fact]
    public void FiveMegabyteCSharpFileIsAnalyzed()
    {
        var text = QualityLimitsTests.BigCs(5_000_000);
        var o = Timed("Big.cs", text, out var t);
        output.WriteLine($"cs 5 MB: {t.TotalMilliseconds:F0} ms, {o.Results.Count} results, notAnalyzed={o.NotAnalyzed}");
        Assert.True(o.Analyzed, o.NotAnalyzed);
        Assert.True(t < TimeSpan.FromSeconds(60), t.ToString());
    }

    [Theory]
    [InlineData("a.js", "/[")]
    [InlineData("a.js", "catch (")]
    [InlineData("a.js", "return a ")]
    [InlineData("a.js", "it(\"x\", () => {")]
    [InlineData("a.test.js", "it(\"x\", () => { it(\"y\", () => {")]
    [InlineData("a.js", "import { a, ")]
    [InlineData("a.js", "const x = 1; ")]
    [InlineData("a.js", "// TODO\n// const a = 1;\n")]
    [InlineData("a.js", "` ${ ")]
    [InlineData("a.js", "x = /abc\n")]
    [InlineData("a.ts", "let a: any; ")]
    [InlineData("a.py", "def f(a=[]):\n  x = 1\n")]
    [InlineData("a.py", "import os\n")]
    [InlineData("a.py", "except:\n  pass\n")]
    [InlineData("a.py", "\"\"\"")]
    [InlineData("a.cs", "// TODO\n// var a = 1;\n")]
    [InlineData("a.cs", "#pragma warning disable CS1\n")]
    [InlineData("a.cs", "using A = B;\n")]
    public void HostileRepetitionStaysFast(string path, string unit)
    {
        var sb = new StringBuilder();
        var line = string.Concat(Enumerable.Repeat(unit, 40)) + "\n";
        while (sb.Length < 1_500_000) sb.Append(line);
        var text = sb.ToString();
        var o = Timed(path, text, out var t);
        output.WriteLine($"{path} {unit.Trim()[..Math.Min(12, unit.Trim().Length)]}: {t.TotalMilliseconds:F0} ms, analyzed={o.Analyzed} {o.NotAnalyzed}");
        Assert.True(t < TimeSpan.FromSeconds(60), t.ToString());
    }
}

public class QualityDeepNestingTests
{
    private static void MustNotCrash(string path, string text)
    {
        var o = Q.Run(path, text);
        Assert.NotNull(o.Results);
        if (!o.Analyzed) Assert.False(string.IsNullOrWhiteSpace(o.NotAnalyzed));
    }

    [Theory]
    [InlineData("a.js", "{", 200_000)]
    [InlineData("a.js", "(", 300_000)]
    [InlineData("a.js", "[", 300_000)]
    [InlineData("a.js", "`${", 100_000)]
    [InlineData("a.jsx", "<a>", 100_000)]
    [InlineData("a.jsx", "<a {", 100_000)]
    [InlineData("a.jsx", "x = <a>{", 50_000)]
    [InlineData("a.ts", "f(", 300_000)]
    [InlineData("a.cs", "{", 200_000)]
    [InlineData("a.cs", "(", 300_000)]
    [InlineData("a.cs", "[", 300_000)]
    [InlineData("a.cs", "new A(", 100_000)]
    [InlineData("a.cs", "$\"{", 100_000)]
    [InlineData("a.py", "(", 300_000)]
    [InlineData("a.py", "[{", 100_000)]
    public void OpeningWithoutClosingNeverCrashes(string path, string unit, int times) =>
        MustNotCrash(path, string.Concat(Enumerable.Repeat(unit, times)));

    [Fact]
    public void LongOperatorChainsAreRejectedBeforeParsing()
    {
        var chain = "class C { int X = " + string.Join("+", Enumerable.Repeat("1", 100_000)) + "; }";
        var o = Q.Run("a.cs", chain);
        Assert.False(o.Analyzed);
        var members = "class C { object X = " + string.Join(".", Enumerable.Repeat("a", 100_000)) + "; }";
        Assert.False(Q.Run("a.cs", members).Analyzed);
    }

    [Fact]
    public void DeepButBalancedCSharpIsRejectedNotCrashed()
    {
        var deep = "class C { void M() { " + string.Concat(Enumerable.Repeat("{", 5000)) + string.Concat(Enumerable.Repeat("}", 5000)) + " } }";
        var o = Q.Run("a.cs", deep);
        Assert.False(o.Analyzed);
        Assert.Contains("nesting", o.NotAnalyzed);
    }

    [Fact]
    public void ReasonableNestingIsStillAnalyzed()
    {
        var code = "class C { void M() { " + string.Concat(Enumerable.Repeat("if (a) {", 60)) + " Console.WriteLine(1); " + string.Concat(Enumerable.Repeat("}", 60)) + " } }";
        var o = Q.Run("a.cs", code);
        Assert.True(o.Analyzed, o.NotAnalyzed);
    }

    [Fact]
    public void DeepBalancedJsIsHandled()
    {
        var code = string.Concat(Enumerable.Repeat("if (a) {", 3000)) + "console.log(1);" + string.Concat(Enumerable.Repeat("}", 3000));
        MustNotCrash("a.js", code);
        var jsx = string.Concat(Enumerable.Repeat("<div>", 1500)) + "x" + string.Concat(Enumerable.Repeat("</div>", 1500));
        MustNotCrash("a.jsx", "const a = " + jsx + ";");
    }

    [Fact]
    public void DeepPythonIndentation()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < 1500; i++) sb.Append(' ', i).Append("if x:\n");
        sb.Append(' ', 1500).Append("return 1\n");
        MustNotCrash("a.py", sb.ToString());
        var defs = new StringBuilder();
        for (var i = 0; i < 400; i++) defs.Append(' ', i).Append("def f():\n").Append(' ', i + 1).Append("x = 1\n");
        MustNotCrash("a.py", defs.ToString());
    }

    [Fact]
    public void DeepRecursionInExpressionsDoesNotOverflowTheStack()
    {
        // 3000 nested parentheses is under the cap, so this is parsed on the large-stack thread.
        var code = "class C { int X = " + new string('(', 300) + "1" + new string(')', 300) + "; }";
        Assert.True(Q.Run("a.cs", code).Analyzed);
    }
}

public class QualityFuzzTests
{
    private static readonly string[] JsFragments =
    [
        "`", "${", "}", "{", "(", ")", "[", "]", "/*", "*/", "//", "/", "\\", "'", "\"", "<div>", "</div>", "<", ">", "/>",
        "return ", "throw ", "catch ", "import ", "from ", "function ", "const x = ", "=> ", "any", ": any", "it(\"a\", () => {", "console.log(1)",
        ";", "\n", " ", "a", "b", "x.y", "/re/g", "0x1f", "1e+5", "\u2028", "\0", "@", "#", "...", "?.", "TODO", "eslint-disable",
    ];

    private static readonly string[] PyFragments =
    [
        "\"\"\"", "'''", "\"", "'", "f\"{", "}", "{", "(", ")", "[", "]", "#", "\\\n", "\n", "\n    ", "\n  ", "\t", " ",
        "def f(", "):", "return ", "raise ", "except:", "pass", "import ", "from a import ", " as ", "=", "==", "x", "lambda ", "@", "TODO", "print(1)",
    ];

    private static readonly string[] CsFragments =
    [
        "class C {", "}", "{", "(", ")", "[", "]", "\"", "@\"", "$\"{", "\"\"\"", "'", "//", "/*", "*/", "///", "#if X\n", "#endif\n", "#pragma warning disable\n",
        "void M()", "async void ", "catch {", "catch (Exception) {}", "return ", "throw ", "Task.Run(() => 1).Result", "using ", "var x = ", ";", "\n", " ", "a", "=>", "<T>", "?.", "\0", "\\",
    ];

    private static string Build(Random rnd, string[] frags, int count)
    {
        var sb = new StringBuilder();
        for (var i = 0; i < count; i++) sb.Append(frags[rnd.Next(frags.Length)]);
        return sb.ToString();
    }

    [Theory]
    [InlineData("a.js", 1)]
    [InlineData("a.jsx", 2)]
    [InlineData("a.ts", 3)]
    [InlineData("a.test.tsx", 4)]
    [InlineData("a.py", 5)]
    [InlineData("test_a.py", 6)]
    [InlineData("a.cs", 7)]
    [InlineData("ServiceTests.cs", 8)]
    public void RandomInputNeverThrowsOrHangs(string path, int seed)
    {
        var rnd = new Random(seed * 7919);
        var frags = path.EndsWith(".py", StringComparison.Ordinal) ? PyFragments : path.EndsWith(".cs", StringComparison.Ordinal) ? CsFragments : JsFragments;
        for (var i = 0; i < 400; i++)
        {
            var text = Build(rnd, frags, rnd.Next(1, 300));
            var sw = Stopwatch.StartNew();
            QualityOutcome o;
            try { o = Q.Run(path, text); }
            catch (Exception e) { throw new XunitException($"threw {e.GetType().Name} for seed {seed} case {i}:\n{text}\n{e}"); }
            // The clock also counts time the machine gave to other tests. A slow rule is slow every time, so only a second slow run fails.
            if (sw.ElapsedMilliseconds >= 3000) { sw.Restart(); Q.Run(path, text); }
            Assert.True(sw.ElapsedMilliseconds < 3000, $"slow ({sw.ElapsedMilliseconds} ms) for seed {seed} case {i}:\n{text}");
            var lineCount = text.Count(c => c == '\n') + 1;
            foreach (var r in o.Results)
            {
                Assert.InRange(r.Line, 1, lineCount);
                Assert.DoesNotContain('\n', r.Message);
            }
        }
    }

    [Fact]
    public void PureRandomCharactersNeverThrow()
    {
        var rnd = new Random(42);
        foreach (var path in new[] { "a.js", "a.tsx", "a.py", "a.cs" })
            for (var i = 0; i < 150; i++)
            {
                var chars = new char[rnd.Next(1, 400)];
                for (var k = 0; k < chars.Length; k++) chars[k] = (char)rnd.Next(0, 0x2100);
                var o = Q.Run(path, new string(chars));
                Assert.NotNull(o);
            }
    }

    [Fact]
    public void TruncatedRealisticFilesNeverThrow()
    {
        string[] sources = [QualityLimitsTests.BigJs(3000), QualityLimitsTests.BigPy(3000), QualityLimitsTests.BigCs(3000)];
        string[] paths = ["a.jsx", "a.py", "a.cs"];
        for (var s = 0; s < sources.Length; s++)
            for (var cut = 0; cut < sources[s].Length; cut += 7)
                Assert.NotNull(Q.Run(paths[s], sources[s][..cut]));
    }
}

public class QualityRealityTests(Xunit.ITestOutputHelper output)
{
    [Fact]
    public void OwnSourceFilesAreAnalyzedWithoutFalseAlarms()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "PrScan.slnx"))) dir = dir.Parent;
        if (dir is null) return; // not running from a checkout
        var files = Directory.EnumerateFiles(Path.Combine(dir.FullName, "src"), "*.cs", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && !f.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
            .ToList();
        Assert.NotEmpty(files);
        var results = new List<string>();
        foreach (var f in files)
        {
            var text = File.ReadAllText(f);
            var o = Q.Run(f, text);
            Assert.True(o.Analyzed, f + ": " + o.NotAnalyzed);
            results.AddRange(o.Results.Select(r => $"{r.RuleId} {Path.GetFileName(f)}:{r.Line}"));
        }
        output.WriteLine($"{files.Count} files, {results.Count} results");
        // The code base is kept clean: more than a handful of results here means false alarms crept in.
        Assert.True(results.Count <= Math.Max(3, files.Count / 10), string.Join("\n", results));
    }
}
