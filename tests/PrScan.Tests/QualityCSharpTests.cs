namespace PrScan.Tests;

public class QualityCSharpRuleTests
{
    private const string Cs = "src/Service.cs", Test = "src/ServiceTests.cs";

    private static string W(string body) => "using System;\nclass C\n{\n" + body + "\n}\n";

    public static IEnumerable<QCase> AllCases() =>
    [
        .. Q.Pair("cs.async-void", Cs, W("async void Run() { await Task.Delay(1); }"), W("async Task Run() { await Task.Delay(1); }")),
        new("cs.async-void", Cs, W("async void OnClick(object sender, EventArgs e) { await Task.Delay(1); }"), false),
        new("cs.async-void", Cs, W("void Run() { }"), false),
        .. Q.Pair("cs.blocking-async", Cs, W("int Run() { return LoadAsync().Result; }"), W("int Run() { return item.Result; }")),
        new("cs.blocking-async", Cs, W("void Run() { SaveAsync().Wait(); }"), true),
        new("cs.blocking-async", Cs, W("void Run() { Task.Run(() => 1).GetAwaiter().GetResult(); }"), true),
        new("cs.blocking-async", Cs, W("void Run() { Task.WaitAll(a, b); }"), true),
        new("cs.blocking-async", Cs, W("void Run() { process.Wait(); }"), false),
        new("cs.blocking-async", Cs, "class P { static void Main() { RunAsync().Wait(); } }", false),
        .. Q.Pair("cs.swallowed-error", Cs, W("void Run() { try { A(); } catch (Exception) { } }"), W("void Run() { try { A(); } catch (Exception e) { Log(e); } }")),
        new("cs.swallowed-error", Cs, W("void Run() { try { A(); } catch { } }"), true),
        new("cs.swallowed-error", Cs, W("void Run() { try { A(); } catch (Exception) { /* the cache may be gone */ } }"), false),
        new("cs.swallowed-error", Cs, W("void Run() { try { A(); } catch (FileNotFoundException) { } }"), false),
        new("cs.swallowed-error", Cs, W("void Run() { try { A(); } catch (Exception e) when (e is IOException) { } }"), false),
        .. Q.Pair("cs.warning-suppression", Cs, "#pragma warning disable CS1591\nclass C { }", "// generated names are fine here\n#pragma warning disable CS1591\nclass C { }"),
        new("cs.warning-suppression", Cs, "#pragma warning disable CS1591 // docs not needed for the DTOs\nclass C { }", false),
        new("cs.warning-suppression", Cs, "#pragma warning restore CS1591\nclass C { }", false),
        new("cs.warning-suppression", Cs, W("[System.Diagnostics.CodeAnalysis.SuppressMessage(\"Design\", \"CA1031\")]\nvoid Run() { }"), true),
        new("cs.warning-suppression", Cs, W("[SuppressMessage(\"Design\", \"CA1031\", Justification = \"top level handler\")]\nvoid Run() { }"), false),
        .. Q.Pair("cs.console-write", Cs, W("void Run() { Console.WriteLine(\"x\"); }"), W("void Run() { logger.Info(\"x\"); }")),
        new("cs.console-write", "src/Program.cs", W("void Run() { Console.WriteLine(\"x\"); }"), false),
        new("cs.console-write", Cs, "class P { static void Main() { Console.WriteLine(1); } }", false),
        new("cs.console-write", Cs, "Console.WriteLine(1);\nclass C { }", false),
        new("cs.console-write", Test, W("void Run() { Console.WriteLine(\"x\"); }"), false),
        new("cs.console-write", Cs, W("void Run() { var s = \"Console.WriteLine(1)\"; Use(s); }"), false),
        .. Q.Pair("cs.unreachable-code", Cs, W("int Run() { return 1; Log(); }"), W("int Run() { if (a) return 1; Log(); return 2; }")),
        new("cs.unreachable-code", Cs, W("void Run() { throw new Exception(); Log(); }"), true),
        new("cs.unreachable-code", Cs, W("void Run() { foreach (var a in b) { continue; Log(); } }"), true),
        new("cs.unreachable-code", Cs, W("int Run(int x) { switch (x) { case 1: return 1; default: return 2; } }"), false),
        new("cs.unreachable-code", Cs, W("int Run() { return Inner(); int Inner() => 1; }"), false),
        .. Q.Pair("cs.unused-local", Cs, W("int Run() { var unused = Compute(); return 1; }"), W("int Run() { var used = Compute(); return used; }")),
        new("cs.unused-local", Cs, W("int Run() { var x = 1; return $\"{x}\".Length; }"), false),
        new("cs.unused-local", Cs, W("int Run() { var x = 1; return nameof(x).Length; }"), false),
        new("cs.unused-local", Cs, W("void Run() { using var s = Open(); }"), false),
        new("cs.unused-local", Cs, W("int Run() { var _ignored = Compute(); return 1; }"), false),
        .. Q.Pair("cs.unused-using", Cs, "using System;\nusing System;\nclass C { }", "using System;\nusing System.Linq;\nclass C { }"),
        new("cs.unused-using", Cs, "using Json = System.Text.Json.JsonSerializer;\nclass C { }", true),
        new("cs.unused-using", Cs, "using Json = System.Text.Json.JsonSerializer;\nclass C { object O => Json.Serialize(1); }", false),
        .. Q.Pair("cs.throw-ex", Cs, W("void Run() { try { A(); } catch (Exception ex) { Log(); throw ex; } }"), W("void Run() { try { A(); } catch (Exception ex) { Log(); throw; } }")),
        new("cs.throw-ex", Cs, W("void Run() { try { A(); } catch (Exception ex) { throw new Exception(\"x\", ex); } }"), false),
        .. Q.Pair("cs.skipped-test", Test, W("[Fact(Skip = \"flaky\")]\npublic void A() { Assert.True(true); }"), W("[Fact]\npublic void A() { Assert.True(x); }")),
        new("cs.skipped-test", Test, W("[Test]\n[Ignore(\"later\")]\npublic void A() { Assert.That(x); }"), true),
        new("cs.skipped-test", Cs, W("[Ignore]\npublic string A { get; set; }"), false),
        .. Q.Pair("cs.test-no-assert", Test, W("[Fact]\npublic void A() { var x = 1; }"), W("[Fact]\npublic void A() { Assert.Equal(1, 1); }")),
        new("cs.test-no-assert", Test, W("[Fact]\npublic void A() { }"), true),
        new("cs.test-no-assert", Test, W("[Fact]\npublic async Task A() { await Run(); }"), false),
        new("cs.test-no-assert", Test, W("[Fact]\npublic void A() { Helper(); }"), false),
        new("cs.test-no-assert", Test, W("public void A() { var x = 1; }"), false),
        .. Q.Pair("cs.meaningless-wrapper", Cs, W("private int Load(int a, int b) { return Fetch(a, b); }"), W("private int Load(int a, int b) { return Fetch(b, a); }")),
        new("cs.meaningless-wrapper", Cs, W("private int Load(int a) => Fetch(a);"), true),
        new("cs.meaningless-wrapper", Cs, W("public int Load(int a) => Fetch(a);"), false),
        new("cs.meaningless-wrapper", Cs, W("private int Load(int a) => Fetch(a, 1);"), false),
        new("cs.meaningless-wrapper", Cs, W("private int Load(int a) => Load(a);"), false),
        .. Q.Pair("cs.stub", Cs, W("int Run() { throw new NotImplementedException(); }"), W("int Run() { throw new InvalidOperationException(); }")),
        new("cs.stub", Cs, W("int Run() => throw new NotImplementedException();"), true),
        new("cs.stub", Cs, W("int Run()\n{\n    // placeholder\n    return 0;\n}"), true),
        new("cs.stub", Cs, W("void Run()\n{\n    // implementation here\n}"), true),
        new("cs.stub", Cs, W("int Run()\n{\n    return 0;\n}"), false),
        .. Q.Pair("cs.todo-no-reference", Cs, W("// TODO: handle the error\nvoid Run() { }"), W("// TODO(#42): handle the error\nvoid Run() { }")),
        new("cs.todo-no-reference", Cs, W("/// <summary>FIXME later</summary>\nvoid Run() { }"), true),
        new("cs.todo-no-reference", Cs, W("string s = \"TODO\";"), false),
        .. Q.Pair("cs.commented-code", Cs, W("// var a = 1;\n// Run(a);\n// Stop();\nvoid X() { }"), W("// This method computes the total.\n// It handles tax and discount.\nvoid X() { }")),
        new("cs.commented-code", Cs, W("/// <code>\n/// var a = 1;\n/// Run(a);\n/// </code>\nvoid X() { }"), false),
        .. Q.Pair("cs.chat-text", Cs, W("// Here's the updated method:\nvoid X() { }"), W("// Updates the method.\nvoid X() { }")),
        new("cs.chat-text", Cs, W("string s = \"Certainly! here you go\";"), false),
        .. Q.Pair("cs.placeholder-comment", Cs, W("// ... rest of the code here\nvoid X() { }"), W("// the rest of the method handles errors\nvoid X() { }")),
        new("cs.placeholder-comment", Cs, W("// in a real implementation this would call the API\nvoid X() { }"), true),
        .. Q.Pair("cs.comment-repeats-code", Cs, W("void X() {\n// increment counter\ncounter++;\n// create new user\nvar user = new User();\n}"), W("void X() {\n// increment counter\ncounter++;\nFoo();\n}")),
        .. Q.Pair("cs.markdown-fence", Cs, "```csharp\nclass C { }\n```", "class C\n{\n    string s = @\"\n```csharp\nfoo\n```\n\";\n}"),
    ];

    public static IEnumerable<object[]> Cases() => Q.Table(AllCases());

    [Theory, MemberData(nameof(Cases))]
    public void Rule(string rule, string path, string code, bool hit) => Q.Check(rule, path, code, hit);

    [Fact]
    public void OnlyAddedLinesAreReported()
    {
        var code = W("void Run() { Console.WriteLine(1); }\nvoid Two() { Console.WriteLine(2); }");
        Assert.Equal(2, Q.Run(Cs, code).Results.Count(r => r.RuleId == "cs.console-write"));
        var one = Q.Run(Cs, code, new HashSet<int> { 5 }).Results;
        Assert.Equal(5, Assert.Single(one).Line);
    }

    [Fact]
    public void BrokenFilesAreNotAnalyzedWithAReason()
    {
        var o = Q.Run(Cs, string.Concat(Enumerable.Repeat("}}} ))) @@@ ### ;;; {{{ (((\n", 100)));
        Assert.False(o.Analyzed);
        Assert.False(string.IsNullOrWhiteSpace(o.NotAnalyzed));
    }

    [Fact]
    public void UnparseableLooseTextDoesNotThrow() =>
        Assert.NotNull(Q.Run(Cs, "class C {\n  void M( {\n    int x = ;\n    \"unterminated\n").Results);
}
