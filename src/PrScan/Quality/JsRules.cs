using System.Text.RegularExpressions;
using static PrScan.Quality.QualityRules;

namespace PrScan.Quality;

/// <summary>Quality and slop rules for JavaScript and TypeScript, working on the token list of <see cref="JsLexer"/>.</summary>
internal sealed partial class JsRules
{
    private readonly string _t;
    private readonly LineIndex _lines;
    private readonly Tok[] _s;           // significant tokens (no comments)
    private readonly Tok[] _comments;    // comment tokens
    private readonly int[] _match;       // matching bracket index, or -1
    private readonly bool _ts;
    private readonly string _path;
    private readonly Collector _c;
    private readonly CancellationToken _ct;
    private readonly List<CommentLine> _commentLines = [];

    private const RegexOptions O = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    [GeneratedRegex(@"@ts-(?:ignore|nocheck)\b(?<rest>.*)", O)]
    private static partial Regex TsIgnoreRx();

    [GeneratedRegex(@"^\s*eslint-disable(?:-next-line|-line)?\b(?<rest>.*)", O)]
    private static partial Regex EslintRx();

    [GeneratedRegex(@"\b(?:stub|placeholder|mock|dummy|fake|for now|temporary|not implemented|simplified|implement)", O | RegexOptions.IgnoreCase)]
    private static partial Regex StubWordRx();

    [GeneratedRegex(@"not (?:yet )?implemented|unimplemented", O | RegexOptions.IgnoreCase)]
    private static partial Regex NotImplementedRx();

    private JsRules(string path, string text, LineIndex lines, List<Tok> toks, bool ts, Collector c, CancellationToken ct)
    {
        _path = path; _t = text; _lines = lines; _ts = ts; _c = c; _ct = ct;
        List<Tok> sig = [], com = [];
        foreach (var k in toks) (k.Kind == TokKind.Comment ? com : sig).Add(k);
        _s = [.. sig];
        _comments = [.. com];
        _match = BuildMatch();
    }

    public static void Analyze(string path, string text, bool ts, bool jsx, Collector c, QualityLimits limits, CancellationToken ct)
    {
        var toks = JsLexer.Lex(text, jsx, limits.MaxNesting, ct);
        var lines = new LineIndex(text);
        var r = new JsRules(path, text, lines, toks, ts, c, ct);
        r.BuildCommentLines();
        r.Run();
    }

    private int[] BuildMatch()
    {
        var m = new int[_s.Length];
        Array.Fill(m, -1);
        List<int> stack = [];
        for (var k = 0; k < _s.Length; k++)
        {
            if (_s[k].Kind != TokKind.Punct) continue;
            var ch = _t[_s[k].Start];
            if (_s[k].End - _s[k].Start != 1) continue;
            if (ch is '(' or '[' or '{') stack.Add(k);
            else if (ch is ')' or ']' or '}')
            {
                if (stack.Count == 0) continue;
                var open = _t[_s[stack[^1]].Start];
                if ((open == '(' && ch == ')') || (open == '[' && ch == ']') || (open == '{' && ch == '}'))
                {
                    m[k] = stack[^1]; m[stack[^1]] = k;
                    stack.RemoveAt(stack.Count - 1);
                }
            }
        }
        return m;
    }

    // ---------- token helpers

    private ReadOnlySpan<char> Txt(int k) => k >= 0 && k < _s.Length ? _t.AsSpan(_s[k].Start, _s[k].End - _s[k].Start) : default;
    private bool IsId(int k, string w) => k >= 0 && k < _s.Length && _s[k].Kind == TokKind.Ident && Txt(k).SequenceEqual(w);
    private bool IsP(int k, char ch) => k >= 0 && k < _s.Length && _s[k].Kind == TokKind.Punct && _s[k].End - _s[k].Start == 1 && _t[_s[k].Start] == ch;
    private bool IsArrow(int k) => k >= 0 && k < _s.Length && _s[k].Kind == TokKind.Punct && Txt(k).SequenceEqual("=>");
    private bool IsKind(int k, TokKind kind) => k >= 0 && k < _s.Length && _s[k].Kind == kind;
    private bool IsDotAccess(int k) => IsP(k - 1, '.') && !IsP(k - 2, '.');
    private int LineOfTok(int k) => _s[k].Line;

    private bool BlankBetween(int a, int b) => _t.AsSpan(a, Math.Max(0, b - a)).IsWhiteSpace();

    private bool IsEmptyBlock(int open) =>
        IsP(open, '{') && _match[open] == open + 1 && BlankBetween(_s[open].End, _s[open + 1].Start);

    // ---------- comments

    private void BuildCommentLines()
    {
        foreach (var cm in _comments)
        {
            var text = _t.AsSpan(cm.Start, cm.End - cm.Start);
            if (text.StartsWith("//", StringComparison.Ordinal))
            {
                var body = text[2..];
                var doc = body.StartsWith("/", StringComparison.Ordinal);
                if (doc) body = body[1..];
                _commentLines.Add(new CommentLine(cm.Line, body.ToString(), _lines.OnlyBlankBefore(cm.Start), doc));
            }
            else if (text.StartsWith("#!", StringComparison.Ordinal))
            {
                continue;
            }
            else
            {
                var doc = text.StartsWith("/**", StringComparison.Ordinal) && !text.StartsWith("/**/", StringComparison.Ordinal);
                var end = text.EndsWith("*/", StringComparison.Ordinal) && text.Length >= 4 ? text.Length - 2 : text.Length;
                var body = text[Math.Min(2, text.Length)..Math.Max(Math.Min(2, text.Length), end)];
                var line = cm.Line;
                var first = true;
                foreach (var part in body.EnumerateLines())
                {
                    var p = part.ToString();
                    if (first) { if (doc && p.StartsWith('*')) p = p[1..]; }
                    else p = p.TrimStart().TrimStart('*');
                    _commentLines.Add(new CommentLine(line, p, first ? _lines.OnlyBlankBefore(cm.Start) : true, doc));
                    first = false;
                    line++;
                }
                if (first) _commentLines.Add(new CommentLine(cm.Line, "", _lines.OnlyBlankBefore(cm.Start), doc));
            }
        }
    }

    private bool CommentsIn(int from, int to, out bool anyMatch, Regex rx)
    {
        anyMatch = false;
        var any = false;
        var lo = Array.BinarySearch(_comments, new Tok(TokKind.Comment, from, from, 0, 0), Comparer<Tok>.Create((a, b) => a.Start.CompareTo(b.Start)));
        if (lo < 0) lo = ~lo;
        for (var i = lo; i < _comments.Length && _comments[i].Start < to; i++)
        {
            any = true;
            if (rx.IsMatch(_t.AsSpan(_comments[i].Start, _comments[i].End - _comments[i].Start))) anyMatch = true;
        }
        return any;
    }

    private bool IsOpaqueAt(int pos)
    {
        // string, template, regex, comment or JSX text covering pos
        var lo = 0; var hi = _allSorted.Length - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >>> 1;
            var t = _allSorted[mid];
            if (pos < t.Start) hi = mid - 1;
            else if (pos >= t.End) lo = mid + 1;
            else return t.Start < pos && t.Kind is TokKind.String or TokKind.Template or TokKind.Regex or TokKind.Comment or TokKind.JsxText;
        }
        return false;
    }

    private Tok[] _allSorted = [];

    // ---------- main

    private static readonly HashSet<string> Controls = new(StringComparer.Ordinal)
    {
        "if","for","while","switch","catch","with","return","typeof","await","function","new","delete","void","in","of","else","do",
    };

    private void Run()
    {
        _allSorted = MergeSorted();
        var n = _s.Length;
        var tooling = IsToolingPath(_path) || (_t.StartsWith("#!", StringComparison.Ordinal));
        var isTestFile = IsTestPath(_path);

        // comments
        var rules = new CommentRuleSet(Flavor.CLike, JsTodo, JsCommentedCode, JsChat, JsPlaceholder, JsRepeat, JsFence);
        CommentRules.Run(_lines, _commentLines, rules, _c, _ct);
        CommentRules.Fences(_lines, IsOpaqueAt, JsFence, _c, _ct);
        foreach (var cl in _commentLines) CommentDirectives(cl);

        var depth = 0;
        var depthAt = new int[n];
        for (var k = 0; k < n; k++)
        {
            if ((k & 0x3FFF) == 0) _ct.ThrowIfCancellationRequested();
            depthAt[k] = depth;
            if (IsP(k, '{')) depth++; else if (IsP(k, '}') && depth > 0) depth--;
            if (_s[k].Kind != TokKind.Ident) continue;
            var w = Txt(k);
            switch (w.Length)
            {
                case 3 when w.SequenceEqual("any") && _ts: CheckAny(k); break;
                case 5 when w.SequenceEqual("catch"): CheckCatch(k); break;
                case 6 when w.SequenceEqual("return"): CheckExit(k); break;
                case 5 when w.SequenceEqual("throw") || w.SequenceEqual("break"): CheckExit(k); break;
                case 8 when w.SequenceEqual("continue"): CheckExit(k); break;
                case 7 when w.SequenceEqual("console"): if (!tooling && !isTestFile) CheckConsole(k); break;
                case 8 when w.SequenceEqual("debugger"): CheckDebugger(k); break;
                case 8 when w.SequenceEqual("function"): CheckWrapperFunction(k); break;
            }
            if (w.SequenceEqual("it") || w.SequenceEqual("test") || w.SequenceEqual("describe") || w.SequenceEqual("context")
                || w.SequenceEqual("xit") || w.SequenceEqual("xdescribe") || w.SequenceEqual("xtest")
                || w.SequenceEqual("fit") || w.SequenceEqual("fdescribe") || w.SequenceEqual("ftest"))
                CheckTest(k, isTestFile);
        }

        // function bodies for arrow/method stubs, wrappers (arrow form)
        for (var k = 0; k < n; k++)
        {
            if (IsId(k, "const") || IsId(k, "let")) CheckWrapperArrow(k);
            if (IsP(k, '{') && _match[k] > 0) CheckBodyAtBrace(k);
        }

        CheckImports();
        CheckUnusedLocals(depthAt);
    }

    private Tok[] MergeSorted()
    {
        // significant and comment tokens in source order
        var all = new Tok[_s.Length + _comments.Length];
        int a = 0, b = 0, i = 0;
        while (a < _s.Length || b < _comments.Length)
        {
            if (b >= _comments.Length || (a < _s.Length && _s[a].Start < _comments[b].Start)) all[i++] = _s[a++];
            else all[i++] = _comments[b++];
        }
        return all;
    }

    private static bool IsToolingPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        string[] segs = ["/bin/", "/scripts/", "/script/", "/cli/", "/tools/", "/tool/", "/examples/", "/example/", "/bench/", "/benchmarks/", "/docs/", "/e2e/", "/cypress/", "/stories/", "/.storybook/"];
        foreach (var s in segs) if (p.Contains(s, StringComparison.Ordinal)) return true;
        var file = p[(p.LastIndexOf('/') + 1)..];
        return file.StartsWith("cli.", StringComparison.Ordinal) || file.Contains(".config.", StringComparison.Ordinal)
            || file.StartsWith("gulpfile", StringComparison.Ordinal) || file.Contains(".stories.", StringComparison.Ordinal);
    }

    internal static bool IsTestPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        return p.Contains(".test.", StringComparison.Ordinal) || p.Contains(".spec.", StringComparison.Ordinal)
            || p.Contains("/__tests__/", StringComparison.Ordinal) || p.Contains("/test/", StringComparison.Ordinal)
            || p.Contains("/tests/", StringComparison.Ordinal);
    }

    private void CommentDirectives(CommentLine cl)
    {
        if (cl.Doc) return;
        var text = cl.Text;
        if (_ts)
        {
            var m = TsIgnoreRx().Match(text);
            if (m.Success && !HasReason(m.Groups["rest"].Value, 2))
                _c.Report(JsTsIgnore, cl.Line, "This TypeScript check is silenced without a reason.");
        }
        var e = EslintRx().Match(text);
        if (e.Success)
        {
            var rest = e.Groups["rest"].Value;
            var dd = rest.IndexOf("--", StringComparison.Ordinal);
            if (dd < 0 || rest[(dd + 2)..].Trim().Length < 3)
                _c.Report(JsEslintDisable, cl.Line, "This lint rule is disabled without a reason.", "Add the reason after -- (for example: eslint-disable-next-line no-console -- reason).");
        }
    }

    private static bool HasReason(string rest, int minWords)
    {
        var r = rest.Trim().TrimStart(':', '-', ' ').Trim();
        return r.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length >= minWords;
    }

    // ---------- rules

    private void CheckAny(int k)
    {
        if (_path.EndsWith(".d.ts", StringComparison.OrdinalIgnoreCase)) return;
        if (IsDotAccess(k)) return;
        var prev = k - 1;
        var ok = IsP(prev, ':') || IsP(prev, '<') || IsP(prev, '|') || IsP(prev, '&') || IsId(prev, "as")
            || (IsP(prev, ',') && IsP(k + 1, '>'));
        if (!ok) return;
        if (IsP(prev, ':') && IsKind(k - 2, TokKind.Ident) && IsP(k - 3, '(') && IsId(k - 4, "catch")) return;
        if (IsP(prev, '<') && !IsP(k + 1, '>') && !IsP(k + 1, ',') && !IsP(k + 1, '[')) return;
        var line = LineOfTok(k);
        if (AcknowledgedAny(line)) return;
        _c.Report(JsAny, line, "This uses 'any', which turns off type checking here.");
    }

    private HashSet<int>? _anyAck;

    private bool AcknowledgedAny(int line)
    {
        if (_anyAck is null)
        {
            _anyAck = [];
            foreach (var cl in _commentLines)
                if (cl.Text.Contains("no-explicit-any", StringComparison.Ordinal)) { _anyAck.Add(cl.Line); _anyAck.Add(cl.Line + 1); }
        }
        return _anyAck.Contains(line);
    }

    private void CheckConsole(int k)
    {
        if (IsDotAccess(k) || !IsP(k + 1, '.') || !IsKind(k + 2, TokKind.Ident) || !IsP(k + 3, '(')) return;
        var m = Txt(k + 2);
        if (m.SequenceEqual("log") || m.SequenceEqual("debug") || m.SequenceEqual("trace") || m.SequenceEqual("dir"))
            _c.Report(JsConsole, LineOfTok(k), "console." + Safe.Name(m) + " looks like leftover debug output.");
    }

    private void CheckDebugger(int k)
    {
        if (IsDotAccess(k)) return;
        var stmtStart = k == 0 || IsP(k - 1, ';') || IsP(k - 1, '{') || IsP(k - 1, '}');
        if (!stmtStart) return;
        if (IsP(k + 1, ';') || k + 1 >= _s.Length || IsP(k + 1, '}') || _s[k + 1].Line > _s[k].Line)
            _c.Report(JsDebugger, LineOfTok(k), "A debugger statement was left in the code.");
    }

    private void CheckCatch(int k)
    {
        if (IsP(k - 1, '.'))
        {
            // promise.catch(() => {})
            if (!IsP(k + 1, '(') || _match[k + 1] < 0) return;
            var close = _match[k + 1];
            var j = k + 2;
            if (IsId(j, "async")) j++;
            if (IsId(j, "function"))
            {
                j++;
                if (IsKind(j, TokKind.Ident)) j++;
                if (!IsP(j, '(') || _match[j] < 0) return;
                j = _match[j] + 1;
            }
            else if (IsP(j, '('))
            {
                if (_match[j] < 0) return;
                j = _match[j] + 1;
                if (!IsArrow(j)) return;
                j++;
            }
            else if (IsKind(j, TokKind.Ident) && IsArrow(j + 1)) j += 2;
            else return;
            if (IsEmptyBlock(j) && _match[j] + 1 == close && !PromiseIsCleanup(k))
                _c.Report(JsSwallowed, LineOfTok(k), "This empty .catch handler hides failures.");
            return;
        }
        if (!(k == 0 || IsP(k - 1, '}'))) return;
        var b = k + 1;
        if (IsP(b, '('))
        {
            if (_match[b] < 0) return;
            b = _match[b] + 1;
        }
        if (IsEmptyBlock(b) && !TryBodyIsCleanup(k - 1))
            _c.ReportRange(JsSwallowed, LineOfTok(k), _s[_match[b]].Line, "This empty catch block swallows the error.");
    }

    /// <summary>For "x.close().catch(...)": the call before .catch is a cleanup call.</summary>
    private bool PromiseIsCleanup(int catchTok)
    {
        var p = catchTok - 2; // token before the dot
        if (!IsP(p, ')') || _match[p] < 1) return false;
        var name = _match[p] - 1;
        return IsKind(name, TokKind.Ident) && Cleanup.IsCleanupName(Txt(name));
    }

    /// <summary>True when the block ending at <paramref name="closeBrace"/> only makes cleanup calls.</summary>
    private bool TryBodyIsCleanup(int closeBrace)
    {
        if (!IsP(closeBrace, '}') || _match[closeBrace] < 0) return false;
        var open = _match[closeBrace];
        if (!IsId(open - 1, "try") || closeBrace - open > 400) return false;
        var calls = 0;
        for (var q = open + 1; q < closeBrace; q++)
        {
            if (_s[q].Kind != TokKind.Ident || !IsP(q + 1, '(')) continue;
            if (Controls.Contains(Txt(q).ToString())) continue;
            calls++;
            if (!Cleanup.IsCleanupName(Txt(q))) return false;
        }
        return calls > 0;
    }

    private void CheckExit(int k)
    {
        if (IsDotAccess(k)) return;
        var prevOk = k == 0 || IsP(k - 1, '{') || IsP(k - 1, '}') || IsP(k - 1, ';') || IsP(k - 1, ':');
        if (!prevOk) return;
        if (IsP(k - 1, ':') && !(IsId(k - 3, "case") || IsId(k - 2, "default") || IsKind(k - 2, TokKind.Ident) && (IsP(k - 3, '{') || IsP(k - 3, ';') || IsP(k - 3, '}')))) return;
        var n = _s.Length;
        var j = k + 1;
        var steps = 0;
        while (j < n)
        {
            if (IsP(j, ';')) break;
            if (++steps > 300) return;
            var s = _s[j];
            if (s.Kind == TokKind.Punct && s.End - s.Start == 1)
            {
                var ch = _t[s.Start];
                if (ch is '(' or '[' or '{')
                {
                    if (_match[j] < 0) return;
                    j = _match[j] + 1;
                    continue;
                }
                if (ch is ')' or ']' or '}') return;
            }
            if (j + 1 < n && _s[j + 1].Line > s.Line && EndsValue(j) && StartsValue(j + 1)) return;
            j++;
        }
        if (j >= n) return;
        var next = j + 1;
        while (IsP(next, ';')) next++;
        if (next >= n || IsP(next, '}')) return;
        if (IsId(next, "case") || IsId(next, "default") || IsId(next, "function") || IsId(next, "break") || IsId(next, "else") || IsId(next, "catch") || IsId(next, "finally")) return;
        if (IsP(next, ')') || IsP(next, ']')) return;
        _c.Report(JsUnreachable, LineOfTok(next), $"This code follows '{Safe.Name(Txt(k))}' and can never run.");
    }

    private bool EndsValue(int j)
    {
        var s = _s[j];
        if (s.Kind is TokKind.Ident or TokKind.Number or TokKind.String or TokKind.Template or TokKind.Regex) return true;
        return IsP(j, ')') || IsP(j, ']') || IsP(j, '}');
    }

    private bool StartsValue(int j) => _s[j].Kind is TokKind.Ident or TokKind.Number or TokKind.String or TokKind.Template or TokKind.Regex || IsP(j, '{');

    // ---------- tests

    private void CheckTest(int k, bool isTestFile)
    {
        if (IsDotAccess(k)) return;
        var w = Txt(k);
        var name = w.ToString();
        var group = name is "describe" or "context" or "xdescribe" or "fdescribe";
        int call;
        if (name is "xit" or "xdescribe" or "xtest" or "fit" or "fdescribe" or "ftest")
        {
            call = k + 1;
            if (IsP(call, '(') && (IsKind(call + 1, TokKind.String) || IsKind(call + 1, TokKind.Template)))
            {
                if (name[0] == 'x') _c.Report(JsSkippedTest, LineOfTok(k), "This test is skipped (" + Safe.Name(w) + ").");
                else _c.Report(JsFocusedTest, LineOfTok(k), "This test is focused (" + Safe.Name(w) + "), so the rest of the suite is skipped.");
            }
            return;
        }
        if (IsP(k + 1, '.') && IsKind(k + 2, TokKind.Ident) && IsP(k + 3, '(')
            && (IsKind(k + 4, TokKind.String) || IsKind(k + 4, TokKind.Template)))
        {
            var mod = Txt(k + 2);
            if (mod.SequenceEqual("skip")) _c.Report(JsSkippedTest, LineOfTok(k), "This test is skipped (" + Safe.Name(w) + ".skip).");
            else if (mod.SequenceEqual("only")) _c.Report(JsFocusedTest, LineOfTok(k), "This test is focused (" + Safe.Name(w) + ".only), so the rest of the suite is skipped.");
            return;
        }
        if (group || !isTestFile || !(name is "it" or "test")) return;
        if (!IsP(k + 1, '(') || !(IsKind(k + 2, TokKind.String) || IsKind(k + 2, TokKind.Template)) || !IsP(k + 3, ',')) return;
        var close = _match[k + 1];
        if (close < 0) return;
        var j = k + 4;
        if (IsId(j, "async")) j++;
        if (IsId(j, "function"))
        {
            j++;
            if (IsKind(j, TokKind.Ident)) j++;
            if (!IsP(j, '(') || _match[j] < 0) return;
            j = _match[j] + 1;
        }
        else if (IsP(j, '('))
        {
            if (_match[j] < 0) return;
            j = _match[j] + 1;
            if (!IsArrow(j)) return;
            j++;
        }
        else if (IsKind(j, TokKind.Ident) && IsArrow(j + 1)) j += 2;
        else return;
        if (!IsP(j, '{') || _match[j] < 0 || _match[j] + 1 != close || _match[j] - j > 5000) return;
        for (var q = j + 1; q < _match[j]; q++)
        {
            if (_s[q].Kind != TokKind.Ident || !IsP(q + 1, '(') && !IsP(q + 1, '<')) continue;
            if (Controls.Contains(Txt(q).ToString())) continue;
            if (IsP(q - 1, '.') && IsId(q - 2, "console")) continue;
            if (IsId(q, "console")) continue;
            return; // a call that may assert
        }
        // any identifier that looks like an assertion keyword without parentheses (e.g. `await expect.poll`) also counts
        for (var q = j + 1; q < _match[j]; q++)
            if (_s[q].Kind == TokKind.Ident && (IsId(q, "expect") || IsId(q, "assert") || IsId(q, "should"))) return;
        _c.Report(JsTestNoAssert, LineOfTok(k), "This test never asserts anything.");
    }

    // ---------- function bodies: stubs

    private void CheckBodyAtBrace(int open)
    {
        var close = _match[open];
        var prev = open - 1;
        var isFunc = false;
        if (IsArrow(prev)) isFunc = true;
        else if (IsP(prev, ')') && _match[prev] > 0)
        {
            var po = _match[prev];
            if (IsKind(po - 1, TokKind.Ident) && !Controls.Contains(Txt(po - 1).ToString())) isFunc = true;
            else if (IsId(po - 1, "function")) isFunc = true;
        }
        if (!isFunc) return;
        var tokCount = close - open - 1;
        var from = _s[open].End; var to = _s[close].Start;
        if (tokCount == 0)
        {
            if (CommentsIn(from, to, out var m, ImplementationHereRx()) && m)
                _c.Report(JsStub, LineOfTok(open), "This function body is empty and a comment says it still needs an implementation.");
            return;
        }
        // throw new Error("not implemented")
        if (IsId(open + 1, "throw") && IsId(open + 2, "new") && IsKind(open + 3, TokKind.Ident) && IsP(open + 4, '(')
            && IsKind(open + 5, TokKind.String) && IsP(open + 6, ')') && (open + 7 == close || (IsP(open + 7, ';') && open + 8 == close))
            && NotImplementedRx().IsMatch(_t.AsSpan(_s[open + 5].Start, _s[open + 5].End - _s[open + 5].Start)))
        {
            _c.Report(JsStub, LineOfTok(open), "This function only throws a 'not implemented' error.");
            return;
        }
        // return <trivial>; with a stub-like comment
        if (IsId(open + 1, "return"))
        {
            var litEnd = open + 2;
            if (IsId(litEnd, "null") || IsId(litEnd, "undefined") || IsId(litEnd, "true") || IsId(litEnd, "false")
                || IsKind(litEnd, TokKind.Number) || IsKind(litEnd, TokKind.String)) litEnd++;
            else if ((IsP(litEnd, '[') && IsP(litEnd + 1, ']')) || (IsP(litEnd, '{') && IsP(litEnd + 1, '}'))) litEnd += 2;
            else return;
            if (IsP(litEnd, ';')) litEnd++;
            if (litEnd != close) return;
            if (CommentsIn(from, to, out var m, StubWordRx()) && m)
                _c.Report(JsStub, LineOfTok(open), "This function returns a fixed value and a comment says it is a placeholder.");
        }
    }

    [GeneratedRegex(@"implementation here|placeholder|\bstub\b|implement (?:me|this|later)", O | RegexOptions.IgnoreCase)]
    private static partial Regex ImplementationHereRx();

    // ---------- wrappers

    /// <summary>Reads "( a , b )" of plain identifiers; returns the index after ")" or -1.</summary>
    private int ParseIdentList(int open, List<string> names)
    {
        if (!IsP(open, '(') || _match[open] < 0) return -1;
        var close = _match[open];
        var j = open + 1;
        while (j < close)
        {
            if (!IsKind(j, TokKind.Ident)) return -1;
            names.Add(Txt(j).ToString());
            j++;
            if (j < close) { if (!IsP(j, ',')) return -1; j++; if (j >= close) return -1; }
        }
        return close + 1;
    }

    private void CheckWrapperFunction(int k)
    {
        if (IsId(k - 1, "export") || IsId(k - 1, "default") || IsId(k - 1, "async")) return;
        if (!IsKind(k + 1, TokKind.Ident)) return;
        var name = Txt(k + 1).ToString();
        List<string> ps = [];
        var j = ParseIdentList(k + 2, ps);
        if (j < 0 || ps.Count == 0) return;
        if (!IsP(j, '{') || _match[j] < 0 || !IsId(j + 1, "return")) return;
        var callee = ParseForward(j + 2, ps, out var after);
        if (callee is null || callee == name) return;
        if (IsP(after, ';')) after++;
        if (after != _match[j]) return;
        _c.Report(JsWrapper, LineOfTok(k), $"'{Safe.Name(name)}' only forwards its arguments to '{Safe.Name(callee)}'.");
    }

    private string? ParseForward(int k, List<string> ps, out int after)
    {
        after = -1;
        if (!IsKind(k, TokKind.Ident) || IsDotAccess(k) || !IsP(k + 1, '(')) return null;
        var callee = Txt(k).ToString();
        if (Controls.Contains(callee) || callee is "this" or "super") return null;
        List<string> args = [];
        var j = ParseIdentList(k + 1, args);
        if (j < 0 || !args.SequenceEqual(ps, StringComparer.Ordinal)) return null;
        after = j;
        return callee;
    }

    private void CheckWrapperArrow(int k)
    {
        if (IsId(k - 1, "export")) return;
        if (!IsKind(k + 1, TokKind.Ident) || !IsP(k + 2, '=')) return;
        var name = Txt(k + 1).ToString();
        List<string> ps = [];
        var j = ParseIdentList(k + 3, ps);
        if (j < 0 || ps.Count == 0 || !IsArrow(j)) return;
        j++;
        int callStart; int expectedEnd;
        if (IsP(j, '{'))
        {
            if (_match[j] < 0 || !IsId(j + 1, "return")) return;
            callStart = j + 2; expectedEnd = _match[j];
        }
        else { callStart = j; expectedEnd = -1; }
        var callee = ParseForward(callStart, ps, out var after);
        if (callee is null || callee == name) return;
        if (IsP(after, ';')) after++;
        if (expectedEnd >= 0 ? after != expectedEnd : !(after >= _s.Length || _s[after].Line > _s[after - 1].Line || IsP(after, ';') || IsP(after, ','))) return;
        if (expectedEnd < 0 && IsP(after, '.')) return;
        _c.Report(JsWrapper, LineOfTok(k), $"'{Safe.Name(name)}' only forwards its arguments to '{Safe.Name(callee)}'.");
    }

    // ---------- imports and locals

    private void CheckImports()
    {
        List<(int First, int Last)> ranges = [];
        List<(string Name, int Line, int StmtLine)> binds = [];
        var n = _s.Length;
        for (var k = 0; k < n; k++)
        {
            if (!IsId(k, "import") || IsDotAccess(k) || IsP(k + 1, '(') || IsP(k + 1, '.')) continue;
            if (!(k == 0 || IsP(k - 1, ';') || IsP(k - 1, '}') || _s[k - 1].Line < _s[k].Line)) continue;
            var j = k + 1;
            if (IsId(j, "type") && !IsId(j + 1, "from") && !IsP(j + 1, ',')) j++;
            if (IsKind(j, TokKind.String)) { ranges.Add((k, j)); continue; }
            List<(string, int)> local = [];
            if (IsKind(j, TokKind.Ident) && !IsId(j, "from") || (IsId(j, "from") && IsP(j + 1, ',')))
            {
                if (IsP(j + 1, '=')) continue; // import x = require(...)
                local.Add((Txt(j).ToString(), LineOfTok(j)));
                j++;
                if (IsP(j, ',')) j++;
            }
            if (IsP(j, '*') && IsId(j + 1, "as") && IsKind(j + 2, TokKind.Ident))
            {
                local.Add((Txt(j + 2).ToString(), LineOfTok(j + 2)));
                j += 3;
            }
            else if (IsP(j, '{') && _match[j] > 0)
            {
                var close = _match[j];
                if (close - j > 5000) continue;
                var q = j + 1;
                while (q < close)
                {
                    if (IsId(q, "type") && IsKind(q + 1, TokKind.Ident) && !IsId(q + 1, "as")) q++;
                    if (!IsKind(q, TokKind.Ident)) { q++; continue; }
                    var first = q;
                    q++;
                    if (IsId(q, "as") && IsKind(q + 1, TokKind.Ident)) { first = q + 1; q += 2; }
                    local.Add((Txt(first).ToString(), LineOfTok(first)));
                    while (q < close && !IsP(q, ',')) q++;
                    q++;
                }
                j = close + 1;
            }
            if (IsId(j, "from") && IsKind(j + 1, TokKind.String))
            {
                ranges.Add((k, j + 1));
                binds.AddRange(local.Select(x => (x.Item1, x.Item2, LineOfTok(k))));
            }
        }
        if (binds.Count == 0) return;
        foreach (var cm in _commentLines) if (cm.Text.Contains("@jsx", StringComparison.Ordinal)) return;
        var used = new HashSet<string>(StringComparer.Ordinal);
        var ri = 0;
        for (var k = 0; k < n; k++)
        {
            while (ri < ranges.Count && ranges[ri].Last < k) ri++;
            if (ri < ranges.Count && k >= ranges[ri].First && k <= ranges[ri].Last) continue;
            if (_s[k].Kind != TokKind.Ident || IsDotAccess(k)) continue;
            used.Add(Txt(k).ToString());
        }
        HashSet<string>? commentWords = null;
        var suppressed = UnusedVarsSuppressions();
        foreach (var (name, line, stmtLine) in binds)
        {
            if (suppressed.All || suppressed.Lines.Contains(line) || suppressed.Lines.Contains(stmtLine)) continue;
            if (name == "React" || used.Contains(name)) continue;
            commentWords ??= CommentWords();
            if (commentWords.Contains(name)) continue;
            _c.Report(JsUnusedImport, line, $"'{Safe.Name(name)}' is imported but never used.");
        }
    }

    [GeneratedRegex(@"eslint-disable(?<kind>-next-line|-line)?\b(?<rest>.*)", O)]
    private static partial Regex EslintAnyRx();

    /// <summary>Lines (or the whole file) where an eslint-disable covers no-unused-vars, or every rule.</summary>
    private (bool All, HashSet<int> Lines) UnusedVarsSuppressions()
    {
        HashSet<int> lines = [];
        var all = false;
        foreach (var cl in _commentLines)
        {
            var m = EslintAnyRx().Match(cl.Text);
            if (!m.Success) continue;
            var rest = m.Groups["rest"].Value;
            var dd = rest.IndexOf("--", StringComparison.Ordinal);
            if (dd >= 0) rest = rest[..dd];
            var covers = rest.Trim().Length == 0 || rest.Contains("no-unused-vars", StringComparison.Ordinal);
            if (!covers) continue;
            var kind = m.Groups["kind"].Value;
            if (kind == "-next-line") lines.Add(cl.Line + 1);
            else if (kind == "-line") lines.Add(cl.Line);
            else all = true;
        }
        return (all, lines);
    }

    private HashSet<string> CommentWords() => CommentRules.Words(_commentLines);

    private void CheckUnusedLocals(int[] depthAt)
    {
        if (_path.EndsWith(".d.ts", StringComparison.OrdinalIgnoreCase)) return;
        List<int> cands = [];
        for (var k = 0; k < _s.Length; k++)
        {
            if (!(IsId(k, "const") || IsId(k, "let") || IsId(k, "var"))) continue;
            if (IsDotAccess(k) || IsId(k - 1, "export") || IsId(k - 1, "declare") || IsP(k - 1, '(')) continue;
            if (!IsKind(k + 1, TokKind.Ident) || !IsP(k + 2, '=') || IsP(k + 3, '=')) continue;
            if (depthAt[k] < 1) continue;
            if (Txt(k + 1).StartsWith("_", StringComparison.Ordinal)) continue;
            cands.Add(k + 1);
        }
        if (cands.Count == 0) return;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var lookup = counts.GetAlternateLookup<ReadOnlySpan<char>>();
        foreach (var t in _s)
        {
            if (t.Kind != TokKind.Ident) continue;
            var span = _t.AsSpan(t.Start, t.End - t.Start);
            if (lookup.TryGetValue(span, out var v)) lookup[span] = v + 1;
            else counts[span.ToString()] = 1;
        }
        foreach (var k in cands)
        {
            var name = Txt(k).ToString();
            if (counts[name] == 1) _c.Report(JsUnusedLocal, LineOfTok(k), $"'{Safe.Name(name)}' is assigned but never used.");
        }
    }
}
