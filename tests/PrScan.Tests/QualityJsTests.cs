using PrScan.Quality;

namespace PrScan.Tests;

public class QualityJsRuleTests
{
    private const string Js = "src/app.js", Ts = "src/app.ts", Tsx = "src/App.tsx", JsTest = "src/app.test.js";

    public static IEnumerable<QCase> AllCases() =>
    [
        .. Q.Pair("js.console-log", Js, "function f() {\n  console.log(\"x\");\n}", "function f() {\n  console.error(\"x\");\n}"),
        new("js.console-log", "scripts/build.js", "console.log(\"building\");", false),
        new("js.console-log", Js, "const s = \"console.log(1)\"; // console.log(2)\nconst t = `console.log(3)`;", false),
        new("js.console-log", "src/cli.js", "console.log(1);", false),
        new("js.console-log", Js, "#!/usr/bin/env node\nconsole.log(1);", false),
        .. Q.Pair("js.debugger", Js, "function f() {\n  debugger;\n}", "const s = \"debugger;\";"),
        .. Q.Pair("js.any", Ts, "let x: any = 1;", "let x: unknown = 1;"),
        new("js.any", Ts, "const y = z as any;", true),
        new("js.any", Ts, "const y: Array<any> = [];", true),
        new("js.any", Ts, "function f(a: any[]) {}", true),
        new("js.any", Ts, "const y = obj.any;", false),
        new("js.any", Ts, "const any = 1;", false),
        new("js.any", Js, "let x = 1; // : any", false),
        new("js.any", Ts, "try { a(); } catch (e: any) { log(e); }", false),
        new("js.any", Ts, "// eslint-disable-next-line @typescript-eslint/no-explicit-any -- third party\nlet x: any = 1;", false),
        .. Q.Pair("js.ts-ignore", Ts, "// @ts-ignore\nconst x: number = \"a\";", "// @ts-ignore: library typings are wrong until v3\nconst x: number = \"a\";"),
        new("js.ts-ignore", Ts, "// @ts-expect-error\nconst x: number = \"a\";", false),
        new("js.ts-ignore", Ts, "const s = \"// @ts-ignore\";", false),
        .. Q.Pair("js.eslint-disable", Js, "/* eslint-disable */\nfoo();", "// eslint-disable-next-line no-console -- dev tool prints on purpose\nfoo();"),
        new("js.eslint-disable", Js, "foo(); // eslint-disable-line no-console", true),
        new("js.eslint-disable", Js, "// eslint-enable\nfoo();", false),
        .. Q.Pair("js.unreachable-code", Js, "function f() {\n  return 1;\n  foo();\n}", "function f() {\n  if (a) return 1;\n  foo();\n}"),
        new("js.unreachable-code", Js, "function f() {\n  throw new Error(\"x\");\n  doIt();\n}", true),
        new("js.unreachable-code", Js, "for (const a of b) {\n  continue;\n  foo();\n}", true),
        new("js.unreachable-code", Js, "switch (x) {\n  case 1:\n    return a;\n  case 2:\n    return b;\n  default:\n    break;\n}", false),
        new("js.unreachable-code", Js, "function f() {\n  return g();\n  function g() { return 1; }\n}", false),
        new("js.unreachable-code", Js, "function f() {\n  return a\n  foo();\n}", false),
        new("js.unreachable-code", Js, "const f = () => { return 1; };\nfoo();", false),
        new("js.unreachable-code", Js, "function f() {\n  switch (x) {\n    case 1: return 1; break;\n  }\n}", false),
        .. Q.Pair("js.swallowed-error", Js, "try { a(); } catch (e) {}", "try { a(); } catch (e) { log(e); }"),
        new("js.swallowed-error", Js, "try { a(); } catch {}", true),
        new("js.swallowed-error", Js, "p.catch(() => {});", true),
        new("js.swallowed-error", Js, "p.catch(function () {});", true),
        new("js.swallowed-error", Js, "p.catch(e => {});", true),
        new("js.swallowed-error", Js, "try { a(); } catch (e) { /* the file may not exist yet */ }", false),
        new("js.swallowed-error", Js, "p.catch(() => log());", false),
        .. Q.Pair("js.unused-import", Js, "import { a, b } from \"x\";\nuse(a);", "import { a, b } from \"x\";\nuse(a, b);"),
        new("js.unused-import", Js, "import x from \"x\";\nfoo();", true),
        new("js.unused-import", Js, "import * as ns from \"m\";\nfoo();", true),
        new("js.unused-import", Js, "import { a as b } from \"m\";\nfoo();", true),
        new("js.unused-import", Js, "import { a } from \"m\";\nobj.a();", true),
        new("js.unused-import", Js, "import \"./side-effect\";\nfoo();", false),
        new("js.unused-import", "src/a.jsx", "import React from \"react\";\nimport Foo from \"./Foo\";\nexport const A = () => <Foo />;", false),
        new("js.unused-import", Ts, "import type { Foo } from \"./foo\";\nlet v: Foo;", false),
        new("js.unused-import", Js, "import { a } from \"m\";\n/** @type {a} */\nlet v;", false),
        new("js.unused-import", Js, "import { a } from \"m\";\nexport { a };", false),
        .. Q.Pair("js.unused-local", Js, "function f() {\n  const unused = compute();\n  return 1;\n}", "function f() {\n  const used = compute();\n  return used;\n}"),
        new("js.unused-local", Js, "const top = 1;\nfoo();", false),
        new("js.unused-local", Js, "function f() {\n  const _ignored = compute();\n  return 1;\n}", false),
        new("js.unused-local", Js, "export const x = 1;", false),
        new("js.unused-local", Js, "for (let i = 0; i < 3; i++) { foo(i); }", false),
        .. Q.Pair("js.skipped-test", Js, "describe.skip(\"a\", () => {});", "describe(\"a\", () => {});"),
        new("js.skipped-test", Js, "it.skip(\"a\", () => {});", true),
        new("js.skipped-test", Js, "xit(\"a\", () => {});", true),
        new("js.skipped-test", Js, "test.skip(\"a\", () => {});", true),
        new("js.skipped-test", Js, "list.skip(1);", false),
        .. Q.Pair("js.focused-test", Js, "it.only(\"a\", () => {});", "it(\"only a\", () => {});"),
        new("js.focused-test", Js, "fit(\"a\", () => {});", true),
        new("js.focused-test", Js, "describe.only(\"a\", () => {});", true),
        .. Q.Pair("js.test-no-assert", JsTest, "it(\"works\", () => {\n  const a = 1;\n});", "it(\"works\", () => {\n  expect(1).toBe(1);\n});"),
        new("js.test-no-assert", JsTest, "test(\"works\", async () => {});", true),
        new("js.test-no-assert", JsTest, "it(\"works\", async () => {\n  await runCase(1);\n});", false),
        new("js.test-no-assert", Js, "it(\"works\", () => {\n  const a = 1;\n});", false),
        .. Q.Pair("js.meaningless-wrapper", Js, "function load(a, b) {\n  return fetchData(a, b);\n}", "function load(a, b) {\n  return fetchData(b, a);\n}"),
        new("js.meaningless-wrapper", Js, "const load = (a) => fetchData(a);", true),
        new("js.meaningless-wrapper", Js, "export function load(a) { return fetchData(a); }", false),
        new("js.meaningless-wrapper", Js, "function load(a) { return this.fetchData(a); }", false),
        new("js.meaningless-wrapper", Js, "function load(a) { return fetchData(a, 1); }", false),
        .. Q.Pair("js.stub", Js, "function f() {\n  throw new Error(\"Not implemented\");\n}", "function f() {\n  throw new Error(\"bad input\");\n}"),
        new("js.stub", Js, "function f() {\n  // placeholder\n  return null;\n}", true),
        new("js.stub", Js, "function g() {\n  // implementation here\n}", true),
        new("js.stub", Js, "function f() {\n  return null;\n}", false),
        new("js.stub", Js, "function f() {\n  // nothing was found\n  return null;\n}", false),
        .. Q.Pair("js.todo-no-reference", Js, "// TODO: fix this later", "// TODO(#123): fix this later"),
        new("js.todo-no-reference", Js, "/* FIXME later */", true),
        new("js.todo-no-reference", Js, "// TODO ABC-12 retry", false),
        new("js.todo-no-reference", Js, "const s = \"TODO\";", false),
        .. Q.Pair("js.commented-code", Js, "// const a = 1;\n// foo(a);\n// bar();", "// This function computes the total.\n// It handles tax and discount."),
        new("js.commented-code", Js, "/*\nif (a) {\n  foo();\n}\n*/", true),
        new("js.commented-code", Js, "// Example:\n//   foo(1);", false),
        new("js.commented-code", Js, "/**\n * Example\n * foo(1);\n * bar(2);\n */\nfunction f() {}", false),
        .. Q.Pair("js.chat-text", Js, "// Here's the updated function:\nfoo();", "// Updates the function.\nfoo();"),
        new("js.chat-text", Js, "// Certainly! This implements the cache.", true),
        new("js.chat-text", Js, "const s = \"Here's the updated list\";", false),
        .. Q.Pair("js.placeholder-comment", Js, "// ... rest of the code here\nfoo();", "// the rest of the function handles errors\nfoo();"),
        new("js.placeholder-comment", Js, "// in a real implementation we would cache this", true),
        new("js.placeholder-comment", Js, "// ... existing code ...", true),
        new("js.placeholder-comment", Js, "const s = \"rest of the code here\";", false),
        .. Q.Pair("js.comment-repeats-code", Js, "// increment counter\ncounter++;\n// create new user\nconst user = new User();", "// increment counter\ncounter++;\nfoo();"),
        new("js.comment-repeats-code", Js, "// increment counter because the API is zero based\ncounter++;\n// create user because of audit\nconst user = new User();", false),
        .. Q.Pair("js.markdown-fence", Js, "```js\nconst a = 1;\n```", "/*\n```js\nfoo\n```\n*/\nfoo();"),
    ];

    public static IEnumerable<object[]> Cases() => Q.Table(AllCases());

    [Theory, MemberData(nameof(Cases))]
    public void Rule(string rule, string path, string code, bool hit) => Q.Check(rule, path, code, hit);

    [Fact]
    public void ResultsCarryMetadataAndOnlyAddedLines()
    {
        const string code = "function f() {\n  console.log(1);\n  console.log(2);\n}";
        var all = Q.Run(Js, code).Results;
        Assert.Equal([2, 3], all.Select(r => r.Line));
        var one = Q.Run(Js, code, new HashSet<int> { 3 }).Results;
        var r = Assert.Single(one);
        Assert.Equal(3, r.Line);
        Assert.Equal("js.console-log", r.RuleId);
        Assert.Equal(QualityKind.Quality, r.Kind);
        Assert.True(r.Severity is QualitySeverity.Low or QualitySeverity.Medium);
        Assert.False(string.IsNullOrWhiteSpace(r.Fix));
        Assert.DoesNotContain('\n', r.Message);
    }

    [Fact]
    public void MultiLineConstructsAnchorOnFirstAddedLine()
    {
        const string code = "x();\n// const a = 1;\n// foo(a);\n// bar();\ny();";
        Assert.Equal(2, Assert.Single(Q.Run(Js, code, new HashSet<int> { 2, 3, 4 }).Results).Line);
        Assert.Equal(3, Assert.Single(Q.Run(Js, code, new HashSet<int> { 3, 4 }).Results).Line);
        Assert.Empty(Q.Run(Js, code, new HashSet<int> { 1, 5 }).Results);
    }

    [Fact]
    public void JsxTextWithCodeLikeWordsIsNotCode()
    {
        const string code = "export const A = () => (\n  <div>\n    console.log(\"x\") return 1; // TODO fix\n    <b>debugger;</b>\n  </div>\n);";
        var ids = Q.Results("src/A.jsx", code).Select(r => r.RuleId).ToList();
        Assert.Empty(ids);
    }

    [Fact]
    public void CodeInsideJsxExpressionsIsStillChecked()
    {
        const string code = "export const A = () => (\n  <div onClick={() => console.log(\"x\")}>{/* TODO fix */}</div>\n);";
        var ids = Q.Results("src/A.jsx", code).Select(r => r.RuleId).ToList();
        Assert.Contains("js.console-log", ids);
        Assert.Contains("js.todo-no-reference", ids);
    }

    [Fact]
    public void ConsoleInsideTemplateExpressionIsChecked() =>
        Assert.Contains(Q.Results(Js, "const s = `a ${console.log(1)} b`;"), r => r.RuleId == "js.console-log");

    [Fact]
    public void ProseCommentsAboutCodeAreNotFlagged()
    {
        const string code = "// We call foo() here because the API needs it.\n// Then bar() cleans up.\nfoo();\nbar();";
        Assert.DoesNotContain(Q.Results(Js, code), r => r.RuleId == "js.commented-code");
    }
}

public class QualityJsLexerTests
{
    private static List<(TokKind Kind, string Text)> Lex(string code, bool jsx = false) =>
        JsLexer.Lex(code, jsx, 400, CancellationToken.None).Select(t => (t.Kind, code[t.Start..t.End])).ToList();

    [Fact]
    public void RegexVersusDivision()
    {
        Assert.DoesNotContain(Lex("a / b / c"), t => t.Kind == TokKind.Regex);
        Assert.DoesNotContain(Lex("(a + b) / 2 / 3"), t => t.Kind == TokKind.Regex);
        Assert.DoesNotContain(Lex("i++ / 2 / 3"), t => t.Kind == TokKind.Regex);
        Assert.Contains(Lex("x = /ab+c/g.test(s)"), t => t is (TokKind.Regex, "/ab+c/g"));
        Assert.Contains(Lex("return /x\\/y/.test(s)"), t => t is (TokKind.Regex, "/x\\/y/"));
        Assert.Contains(Lex("f(/[/]/)"), t => t is (TokKind.Regex, "/[/]/"));
    }

    [Fact]
    public void NestedTemplates()
    {
        var toks = Lex("`a ${ `b ${c} d` } e` + x");
        Assert.Contains(toks, t => t is (TokKind.Ident, "c"));
        Assert.Contains(toks, t => t is (TokKind.Ident, "x"));
        Assert.Equal(1, toks.Count(t => t.Kind == TokKind.Ident && t.Text == "c"));
        Assert.DoesNotContain(toks, t => t.Kind == TokKind.Ident && t.Text is "a" or "b" or "d" or "e");
    }

    [Fact]
    public void BracesInsideTemplateExpressionsBalance()
    {
        var toks = Lex("`${ {a: 1}.a } text` + y");
        Assert.Contains(toks, t => t is (TokKind.Ident, "y"));
        Assert.DoesNotContain(toks, t => t.Kind == TokKind.Ident && t.Text == "text");
    }

    [Fact]
    public void StringsHoldCommentMarkers()
    {
        var toks = Lex("const u = \"http://x.com\"; // real\nconst v = '/* no */';");
        Assert.Equal(1, toks.Count(t => t.Kind == TokKind.Comment));
        Assert.Equal(2, toks.Count(t => t.Kind == TokKind.String));
    }

    [Fact]
    public void JsxTextIsNotCode()
    {
        var toks = Lex("const a = <div class=\"x\">if (a) return b; {c}</div>;", jsx: true);
        Assert.Contains(toks, t => t.Kind == TokKind.JsxText && t.Text.Contains("return b", StringComparison.Ordinal));
        Assert.DoesNotContain(toks, t => t.Kind == TokKind.Ident && t.Text == "return");
        Assert.Contains(toks, t => t is (TokKind.Ident, "c"));
    }

    [Fact]
    public void ComparisonIsNotJsx()
    {
        var toks = Lex("if (a < b && c > d) { x = a < b; }", jsx: true);
        Assert.DoesNotContain(toks, t => t.Kind == TokKind.JsxText);
        Assert.Contains(toks, t => t is (TokKind.Ident, "d"));
    }

    [Fact]
    public void UnterminatedConstructsEndSafely()
    {
        var s = Lex("const a = 'abc\nconst b = 1;");
        Assert.Contains(s, t => t is (TokKind.Ident, "b"));
        var c = Lex("a; /* never closed\nb;");
        Assert.Equal(TokKind.Comment, c[^1].Kind);
        var t1 = Lex("`never ${closed");
        Assert.NotEmpty(t1);
        var r = Lex("x = /abc\ny = 2");
        Assert.Contains(r, t => t is (TokKind.Ident, "y"));
        Assert.NotEmpty(Lex("<div><span {"));
        Assert.NotEmpty(Lex("<div", true));
    }

    [Fact]
    public void LineNumbersSurviveMultiLineTokens()
    {
        const string code = "a;\n`x\ny\nz`;\n/* c\n d */ b;";
        var toks = JsLexer.Lex(code, false, 400, CancellationToken.None);
        Assert.Equal(6, toks.First(t => code[t.Start..t.End] == "b").Line);
    }

    [Fact]
    public void ShebangIsAComment() =>
        Assert.Equal(TokKind.Comment, Lex("#!/usr/bin/env node\nfoo();")[0].Kind);
}
