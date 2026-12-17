using PrScan.Quality;

namespace PrScan.Tests;

public class QualityPythonRuleTests
{
    private const string Py = "app/service.py", PyTest = "tests/test_service.py";

    public static IEnumerable<QCase> AllCases() =>
    [
        .. Q.Pair("py.bare-except", Py, "try:\n    run()\nexcept:\n    log()\n", "try:\n    run()\nexcept ValueError:\n    log()\n"),
        .. Q.Pair("py.swallowed-error", Py, "try:\n    run()\nexcept Exception:\n    pass\n", "try:\n    run()\nexcept Exception:\n    log()\n"),
        new("py.swallowed-error", Py, "try:\n    run()\nexcept Exception: pass\n", true),
        new("py.swallowed-error", Py, "try:\n    run()\nexcept Exception as e:\n    pass\n", true),
        new("py.swallowed-error", Py, "try:\n    run()\nexcept Exception:\n    # the cache may be gone, nothing to do\n    pass\n", false),
        new("py.swallowed-error", Py, "try:\n    import json\nexcept ImportError:\n    pass\n", false),
        .. Q.Pair("py.mutable-default", Py, "def f(a, items=[]):\n    return items\n", "def f(a, items=None):\n    return items\n"),
        new("py.mutable-default", Py, "def f(a, opts={}):\n    return opts\n", true),
        new("py.mutable-default", Py, "def f(a, opts=dict()):\n    return opts\n", true),
        new("py.mutable-default", Py, "def f(a, t=(1, 2)):\n    return t\n", false),
        new("py.mutable-default", Py, "x = f(a=[])\n", false),
        .. Q.Pair("py.print", Py, "def f():\n    print(\"debug\")\n", "def f():\n    log.info(\"x\")\n"),
        new("py.print", "scripts/run.py", "print(\"hello\")\n", false),
        new("py.print", Py, "import argparse\nprint(\"hello\")\n", false),
        new("py.print", Py, "def main():\n    print(1)\nif __name__ == \"__main__\":\n    main()\n", false),
        new("py.print", PyTest, "print(1)\n", false),
        new("py.print", Py, "s = \"print(1)\"  # print(2)\n", false),
        .. Q.Pair("py.breakpoint", Py, "def f():\n    breakpoint()\n", "def f():\n    pass\n"),
        new("py.breakpoint", Py, "import pdb\npdb.set_trace()\n", true),
        .. Q.Pair("py.unused-import", Py, "import os\nimport sys\nprint(sys.argv)\n", "import os\nimport sys\nprint(os.name, sys.argv)\n"),
        new("py.unused-import", Py, "from a import b, c\nuse(b)\n", true),
        new("py.unused-import", Py, "import numpy as np\nfoo()\n", true),
        new("py.unused-import", Py, "import os.path\nfoo()\n", true),
        new("py.unused-import", Py, "from a import b\nuse(b)\n", false),
        new("py.unused-import", Py, "from __future__ import annotations\nfoo()\n", false),
        new("py.unused-import", Py, "from a import *\nfoo()\n", false),
        new("py.unused-import", "pkg/__init__.py", "from .a import b\n", false),
        new("py.unused-import", Py, "from a import b\n__all__ = [\"b\"]\n", false),
        new("py.unused-import", Py, "from a import Thing\ndef f(x: \"Thing\"):\n    return x\n", false),
        new("py.unused-import", Py, "import os  # noqa\nfoo()\n", false),
        new("py.unused-import", Py, "try:\n    import ujson\nexcept ImportError:\n    ujson = None\n", false),
        new("py.unused-import", Py, "import a\nx = obj.a\n", true),
        .. Q.Pair("py.unused-local", Py, "def f():\n    unused = compute()\n    return 1\n", "def f():\n    used = compute()\n    return used\n"),
        new("py.unused-local", Py, "def f(name):\n    greeting = 1\n    return f\"hi {greeting}\"\n", false),
        new("py.unused-local", Py, "x = 1\n", false),
        new("py.unused-local", Py, "def f():\n    _tmp = compute()\n    return 1\n", false),
        new("py.unused-local", Py, "def f():\n    x = 1\n    return locals()\n", false),
        .. Q.Pair("py.unreachable-code", Py, "def f():\n    return 1\n    log()\n", "def f():\n    if a:\n        return 1\n    log()\n"),
        new("py.unreachable-code", Py, "def f():\n    raise ValueError()\n    log()\n", true),
        new("py.unreachable-code", Py, "for a in b:\n    continue\n    log()\n", true),
        new("py.unreachable-code", Py, "def f():\n    for a in b:\n        return a\n    else:\n        log()\n", false),
        new("py.unreachable-code", Py, "def f():\n    try:\n        return 1\n    except Exception:\n        log()\n", false),
        .. Q.Pair("py.skipped-test", PyTest, "@pytest.mark.skip\ndef test_a():\n    assert 1\n", "def test_a():\n    assert 1\n"),
        new("py.skipped-test", PyTest, "@unittest.skip(\"later\")\ndef test_a():\n    assert 1\n", true),
        new("py.skipped-test", PyTest, "@pytest.mark.skipif(cond, reason=\"x\")\ndef test_a():\n    assert 1\n", false),
        .. Q.Pair("py.test-no-assert", PyTest, "def test_a():\n    x = 1\n", "def test_a():\n    assert 1 == 1\n"),
        new("py.test-no-assert", PyTest, "def test_a():\n    pass\n", true),
        new("py.test-no-assert", PyTest, "def test_a():\n    helper()\n", false),
        new("py.test-no-assert", PyTest, "def test_a():\n    with pytest.raises(ValueError):\n        run()\n", false),
        new("py.test-no-assert", Py, "def test_a():\n    x = 1\n", false),
        .. Q.Pair("py.bare-suppression", Py, "x = f()  # type: ignore\n", "x = f()  # type: ignore[arg-type]\n"),
        new("py.bare-suppression", Py, "import os  # noqa\n", true),
        new("py.bare-suppression", Py, "import os  # noqa: F401\n", false),
        new("py.bare-suppression", Py, "x = f()  # type: ignore  # upstream stubs are missing\n", false),
        .. Q.Pair("py.meaningless-wrapper", Py, "def _load(a, b):\n    return fetch(a, b)\n", "def _load(a, b):\n    return fetch(b, a)\n"),
        new("py.meaningless-wrapper", Py, "def load(a, b):\n    return fetch(a, b)\n", false),
        new("py.meaningless-wrapper", Py, "def _load(a, b):\n    return obj.fetch(a, b)\n", false),
        .. Q.Pair("py.stub", Py, "def f():\n    # placeholder\n    pass\n", "def f():\n    pass\n"),
        new("py.stub", Py, "def f():\n    # stub for now\n    return None\n", true),
        new("py.stub", Py, "def f():\n    raise NotImplementedError\n", false),
        .. Q.Pair("py.todo-no-reference", Py, "# TODO: fix this later\n", "# TODO(#12): fix this later\n"),
        new("py.todo-no-reference", Py, "s = \"TODO\"\n", false),
        new("py.todo-no-reference", Py, "# FIXME PROJ-77 retry\n", false),
        .. Q.Pair("py.commented-code", Py, "# import os\n# x = compute(1)\n# print(x)\n", "# This function computes the total.\n# It handles tax and discount.\n"),
        new("py.commented-code", Py, "# Example:\n#   foo(1)\n", false),
        .. Q.Pair("py.chat-text", Py, "# Here's the updated function:\nx = 1\n", "# Updates the function.\nx = 1\n"),
        new("py.chat-text", Py, "s = \"Let me know if you need help\"\n", false),
        .. Q.Pair("py.placeholder-comment", Py, "# ... rest of the code here\nx = 1\n", "# the rest of the function handles errors\nx = 1\n"),
        new("py.placeholder-comment", Py, "# in a real implementation we would cache this\nx = 1\n", true),
        .. Q.Pair("py.comment-repeats-code", Py, "# increment counter\ncounter += 1\n# create new user\nuser = User()\n", "# increment counter\ncounter += 1\nfoo()\n"),
        .. Q.Pair("py.markdown-fence", Py, "```python\nx = 1\n```\n", "doc = \"\"\"\n```python\nx = 1\n```\n\"\"\"\n"),
    ];

    public static IEnumerable<object[]> Cases() => Q.Table(AllCases());

    [Theory, MemberData(nameof(Cases))]
    public void Rule(string rule, string path, string code, bool hit) => Q.Check(rule, path, code, hit);

    [Fact]
    public void OnlyAddedLinesAreReported()
    {
        const string code = "def f():\n    print(1)\n    print(2)\n";
        Assert.Equal([2, 3], Q.Run(Py, code).Results.Select(r => r.Line));
        Assert.Equal(3, Assert.Single(Q.Run(Py, code, new HashSet<int> { 3 }).Results).Line);
    }
}

public class QualityPythonLexerTests
{
    private static PyLexResult Lex(string code) => PyLexer.Lex(code, CancellationToken.None);

    [Fact]
    public void TripleQuotedStringsHideCode()
    {
        const string code = "x = \"\"\"\nimport os\n# not a comment\nreturn 1\n\"\"\"\ny = 2\n";
        var r = Lex(code);
        Assert.Empty(r.Comments);
        Assert.DoesNotContain(r.Tokens, t => t.Kind == TokKind.Ident && code[t.Start..t.End] is "import" or "return");
        Assert.Contains(r.Tokens, t => t.Kind == TokKind.Ident && code[t.Start..t.End] == "y");
        Assert.Equal(6, r.Tokens.First(t => code[t.Start..t.End] == "y").Line);
    }

    [Fact]
    public void FStringsAndPrefixesAreStrings()
    {
        const string code = "a = f\"{x} # not comment\"\nb = rb'abc'\nc = u\"d\"\n";
        var r = Lex(code);
        Assert.Empty(r.Comments);
        Assert.Equal(3, r.Tokens.Count(t => t.Kind == TokKind.String));
    }

    [Fact]
    public void IndentationAndLogicalLines()
    {
        const string code = "def f(a,\n      b):\n    x = (1 +\n         2)\n\n    # comment\n    return x\ny = 1\n";
        var r = Lex(code);
        Assert.Equal([0, 4, 4, 0], r.Lines.Select(l => l.Indent));
        Assert.Equal(1, r.Lines[0].Line);
        Assert.Equal(2, r.Lines[0].EndLine);
        Assert.Single(r.Comments);
    }

    [Fact]
    public void BackslashContinuation()
    {
        var r = Lex("x = 1 + \\\n    2\ny = 3\n");
        Assert.Equal(2, r.Lines.Count);
    }

    [Fact]
    public void HashInsideStringIsNotAComment()
    {
        var r = Lex("s = 'a # b'  # real\n");
        Assert.Single(r.Comments);
    }

    [Fact]
    public void UnterminatedConstructsEndSafely()
    {
        Assert.NotEmpty(Lex("s = 'abc\nx = 1\n").Tokens);
        Assert.Contains(Lex("s = 'abc\nx = 1\n").Tokens, t => t.Kind == TokKind.Ident);
        Assert.NotEmpty(Lex("s = \"\"\"never closed\nx = 1").Tokens);
        Assert.NotEmpty(Lex("f(((((").Tokens);
        Assert.NotNull(Lex(")))))\n  x\n").Lines);
    }
}
