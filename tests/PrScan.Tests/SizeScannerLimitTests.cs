using System.Diagnostics;
using PrScan.Scanners;

namespace PrScan.Tests;

public sealed class SizeScannerLimitTests
{
    private static LoadedFile Load(string[] lines) => new("src/x.cs", LoadStatus.Ok, "", lines, null, 0);

    [Fact]
    public void Lines_of_many_open_braces_stop_at_the_depth_cap_quickly()
    {
        var line = new string('{', 19_999);
        var lf = Load(Enumerable.Repeat(line, 50).ToArray());
        List<ScannerFinding> into = [];
        var sw = Stopwatch.StartNew();
        var complete = SizeScanner.FindBraceBlocks("src/x.cs", lf, 60, 5, into, CancellationToken.None);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), sw.Elapsed.ToString());
        Assert.False(complete);
    }

    [Fact]
    public void Two_hundred_thousand_nested_function_lines_finish_fast()
    {
        var lines = Enumerable.Range(0, 200_000).Select(_ => "f(){").Concat(Enumerable.Repeat("}", 200_000)).ToArray();
        var sw = Stopwatch.StartNew();
        SizeScanner.FindBraceBlocks("src/x.cs", Load(lines), 60, 5, [], CancellationToken.None);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), sw.Elapsed.ToString());
    }

    [Fact]
    public void Deeply_nested_python_defs_finish_fast()
    {
        var lines = Enumerable.Range(0, 3000).Select(i => new string(' ', i) + "def f" + i + "():").Append(new string(' ', 3000) + "pass").ToArray();
        var sw = Stopwatch.StartNew();
        SizeScanner.FindPythonBlocks("src/x.py", Load(lines), 60, 5, [], CancellationToken.None);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), sw.Elapsed.ToString());
    }

    [Fact]
    public void Normal_long_function_and_deep_nesting_keep_their_rule_ids()
    {
        string[] cs = ["class A", "{", "    void M(int a)", "    {", .. Enumerable.Range(0, 30).Select(i => $"        var v{i} = {i};"),
            "        if (a) {", "        if (a) {", "        if (a) {", "        if (a) {", "        if (a) {", "        if (a) {", "        }", "        }", "        }", "        }", "        }", "        }", "    }", "}"];
        List<ScannerFinding> into = [];
        Assert.True(SizeScanner.FindBraceBlocks("src/x.cs", Load(cs), 20, 3, into, CancellationToken.None));
        Assert.Contains(into, f => f.RuleId == "size-long-function");
        Assert.Contains(into, f => f.RuleId == "size-deep-nesting");

        string[] py = ["def m(a):", .. Enumerable.Range(0, 30).Select(i => $"    v{i} = {i}"), "    if a:", "        if a:", "            if a:", "                if a:", "                    x = 1", "y = 2"];
        List<ScannerFinding> p = [];
        SizeScanner.FindPythonBlocks("src/x.py", Load(py), 20, 3, p, CancellationToken.None);
        Assert.Contains(p, f => f.RuleId == "size-long-function");
        Assert.Contains(p, f => f.RuleId == "size-deep-nesting");
    }
}
