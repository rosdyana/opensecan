using PrScan.Quality;

namespace PrScan.Tests;

/// <summary>One example for a rule: the code must (Hit) or must not (!Hit) produce the rule on any line.</summary>
public sealed record QCase(string Rule, string Path, string Code, bool Hit);

internal static class Q
{
    public static HashSet<int> AllLines(string code) => [.. Enumerable.Range(1, code.Count(c => c == '\n') + 1)];

    public static QualityOutcome Run(string path, string code) => QualityAnalyzer.Analyze(path, code, AllLines(code));

    public static QualityOutcome Run(string path, string code, IReadOnlySet<int> added) => QualityAnalyzer.Analyze(path, code, added);

    public static List<QualityResult> Results(string path, string code)
    {
        var o = Run(path, code);
        Assert.True(o.Analyzed, "not analyzed: " + o.NotAnalyzed);
        return [.. o.Results];
    }

    public static IEnumerable<object[]> Table(IEnumerable<QCase> cases) =>
        cases.Select(c => new object[] { c.Rule, c.Path, c.Code, c.Hit });

    public static void Check(string rule, string path, string code, bool hit)
    {
        var results = Results(path, code);
        var found = results.Any(r => r.RuleId == rule);
        Assert.True(found == hit,
            (hit ? "expected " : "did not expect ") + rule + " for:\n" + code + "\nresults: " + string.Join(", ", results.Select(r => r.RuleId + "@" + r.Line)));
    }

    public static IEnumerable<QCase> Pair(string rule, string path, string hit, string miss) =>
        [new(rule, path, hit, true), new(rule, path, miss, false)];
}
