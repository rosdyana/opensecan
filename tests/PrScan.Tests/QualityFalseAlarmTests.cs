using PrScan.Quality;

namespace PrScan.Tests;

/// <summary>Regressions for false alarms found on real code.</summary>
public class QualityFalseAlarmTests
{
    private const string Js = "src/app.js", Ts = "src/app.ts", Py = "app/service.py", Cs = "src/Service.cs";

    private static string W(string body) => "using System;\nclass C\n{\n" + body + "\n}\n";

    public static IEnumerable<QCase> AllCases() =>
    [
        // 1. class attributes inside a class nested in a function are not locals
        new("py.unused-local", Py, "def test_a():\n    class FakeProc:\n        returncode = 3\n    run(FakeProc)\n", false),
        new("py.unused-local", Py, "def test_a():\n    class FakeProc:\n        returncode = 3\n    unused = 1\n    run(FakeProc)\n", true),

        // 2. separators and headings are not comments that repeat code
        new("py.comment-repeats-code", Py, "# -------- assets: list\nassets = []\n# ======== users: list\nusers = []\n", false),
        new("py.comment-repeats-code", Py, "# ### assets ###\nassets = []\n# ### users ###\nusers = []\n", false),
        new("py.comment-repeats-code", Py, "# assets\n\nassets = []\n# users\n\nusers = []\n", false),
        new("js.comment-repeats-code", Js, "// ---- counter ----\nlet counter = 0;\n// ---- user ----\nlet user = 1;\n", false),
        new("py.comment-repeats-code", Py, "# increment counter\ncounter += 1\n# create new user\nuser = User()\n", true),

        // 3. noqa and eslint-disable for unused imports, re-exports
        new("py.unused-import", Py, "import os  # noqa\nfoo()\n", false),
        new("py.unused-import", Py, "import os  # noqa: F401\nfoo()\n", false),
        new("py.unused-import", Py, "import os  # noqa: E501\nfoo()\n", true),
        new("py.unused-import", Py, "from a import (\n    b,  # noqa: F401\n    c,\n)\nfoo()\n", false),
        new("py.unused-import", Py, "from a import (  # noqa\n    b,\n    c,\n)\nfoo()\n", false),
        new("py.unused-import", "pkg/__init__.py", "from .a import b\nfrom .c import d\n", false),
        new("js.unused-import", Js, "// eslint-disable-next-line no-unused-vars\nimport { a } from \"m\";\nfoo();\n", false),
        new("js.unused-import", Ts, "// eslint-disable-next-line @typescript-eslint/no-unused-vars\nimport { a } from \"m\";\nfoo();\n", false),
        new("js.unused-import", Js, "import { a } from \"m\"; // eslint-disable-line no-unused-vars\nfoo();\n", false),
        new("js.unused-import", Js, "/* eslint-disable no-unused-vars */\nimport { a } from \"m\";\nfoo();\n", false),
        new("js.unused-import", Js, "// eslint-disable-next-line no-console\nimport { a } from \"m\";\nfoo();\n", true),
        new("js.unused-import", Js, "import { a } from \"m\";\nfoo();\n", true),

        // 4. ordinary prose with the word placeholder
        new("js.placeholder-comment", Js, "// when the layout has no placeholder for it, we skip the slot\nfoo();\n", false),
        new("py.placeholder-comment", Py, "# the input shows a placeholder for empty values\nx = 1\n", false),
        new("cs.placeholder-comment", Cs, W("// the grid has no placeholder for it\nvoid X() { }"), false),
        new("js.placeholder-comment", Js, "// placeholder implementation until the API exists\nfoo();\n", true),
        new("py.placeholder-comment", Py, "# placeholder for the real parser\nx = 1\n", true),
        new("cs.placeholder-comment", Cs, W("// placeholder for the actual client\nvoid X() { }"), true),

        // 6. cleanup calls are usually ignored on purpose
        new("js.swallowed-error", Js, "video.play().catch(() => {});\n", false),
        new("js.swallowed-error", Js, "stream.close().catch(() => {});\n", false),
        new("js.swallowed-error", Js, "await fs.rm(dir, { recursive: true }).catch(() => {});\n", false),
        new("js.swallowed-error", Js, "try { server.close(); } catch (e) {}\n", false),
        new("js.swallowed-error", Js, "try { controller.abort(); socket.disconnect(); } catch {}\n", false),
        new("js.swallowed-error", Js, "fetchData().catch(() => {});\n", true),
        new("js.swallowed-error", Js, "try { save(); close(); } catch (e) {}\n", true),
        new("cs.swallowed-error", Cs, W("void X() { try { stream.Dispose(); } catch (Exception) { } }"), false),
        new("cs.swallowed-error", Cs, W("void X() { try { File.Delete(p); } catch { } }"), false),
        new("cs.swallowed-error", Cs, W("void X() { try { Save(); } catch { } }"), true),
        new("py.swallowed-error", Py, "try:\n    proc.kill()\nexcept Exception:\n    pass\n", false),
        new("py.swallowed-error", Py, "try:\n    os.unlink(path)\nexcept Exception:\n    pass\n", false),
        new("py.bare-except", Py, "try:\n    run()\nexcept:\n    log()\n", true),
        new("py.swallowed-error", Py, "try:\n    save()\nexcept Exception:\n    pass\n", true),
    ];

    public static IEnumerable<object[]> Cases() => Q.Table(AllCases());

    [Theory, MemberData(nameof(Cases))]
    public void Rule(string rule, string path, string code, bool hit) => Q.Check(rule, path, code, hit);

    // 5. generated files
    [Theory]
    [InlineData("src/routeTree.gen.ts", "console.log(1);")]
    [InlineData("src/api.gen.js", "console.log(1);")]
    [InlineData("src/schema.generated.ts", "console.log(1);")]
    [InlineData("Models/Foo.g.cs", "class C { }")]
    [InlineData("Forms/Main.Designer.cs", "class C { }")]
    [InlineData("src/a.ts", "// @generated by a tool\nconsole.log(1);")]
    [InlineData("src/a.js", "/* This file is auto-generated. Do not edit. */\nconsole.log(1);")]
    [InlineData("a.py", "# Automatically generated by protoc\nprint(1)\n")]
    [InlineData("A.cs", "// <auto-generated>\n// </auto-generated>\nclass C { }")]
    public void GeneratedFilesAreNotAnalyzed(string path, string code)
    {
        var o = Q.Run(path, code);
        Assert.False(o.Analyzed);
        Assert.Equal("generated file", o.NotAnalyzed);
    }

    [Fact]
    public void GeneratedMarkerOnlyCountsInTheFirstTwentyLines()
    {
        var code = string.Concat(Enumerable.Repeat("x();\n", 25)) + "// auto-generated mention\nconsole.log(1);\n";
        Assert.True(Q.Run("a.js", code).Analyzed);
        Assert.True(Q.Run("src/generator.ts", "console.log(1);").Analyzed);
    }

    // internal guard: message length
    [Fact]
    public void MessagesAreNeverLongerThanFourHundredCharacters()
    {
        var longName = new string('a', 5000);
        var code = $"function f() {{\n  const {longName} = compute();\n  return 1;\n}}\nfunction {longName}(a) {{ return {longName}b(a); }}\n";
        var results = Q.Run("a.js", code).Results;
        Assert.NotEmpty(results);
        Assert.All(results, r => { Assert.True(r.Message.Length <= 400); Assert.True(r.Fix.Length <= 400); });
        Assert.Equal(400, Collector.Clip(new string('x', 1000)).Length);
        Assert.DoesNotContain('\n', Collector.Clip("a\nb"));
    }
}
