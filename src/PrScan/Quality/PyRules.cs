using System.Text.RegularExpressions;
using static PrScan.Quality.QualityRules;

namespace PrScan.Quality;

/// <summary>Quality and slop rules for Python on the tokens and logical lines of <see cref="PyLexer"/>.</summary>
internal sealed partial class PyRules
{
    private const RegexOptions O = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;

    [GeneratedRegex(@"^\s*type:\s*ignore(?<rest>.*)", O)]
    private static partial Regex TypeIgnoreRx();

    [GeneratedRegex(@"^\s*noqa(?<rest>.*)", O | RegexOptions.IgnoreCase)]
    private static partial Regex NoqaRx();

    [GeneratedRegex(@"\b(?:stub|placeholder|mock|dummy|fake|for now|temporary|not implemented|simplified|implement)", O | RegexOptions.IgnoreCase)]
    private static partial Regex StubWordRx();

    private readonly string _path;
    private readonly string _t;
    private readonly LineIndex _lines;
    private readonly Tok[] _s;
    private readonly Tok[] _comments;
    private readonly PyLine[] _l;
    private readonly int[] _blockEnd;
    private readonly Collector _c;
    private readonly CancellationToken _ct;
    private readonly List<CommentLine> _commentLines = [];

    private PyRules(string path, string text, PyLexResult lx, Collector c, CancellationToken ct)
    {
        _path = path; _t = text; _c = c; _ct = ct;
        _lines = new LineIndex(text);
        _s = [.. lx.Tokens];
        _comments = [.. lx.Comments];
        _l = [.. lx.Lines];
        _blockEnd = new int[_l.Length];
        List<int> stack = [];
        for (var j = 0; j < _l.Length; j++)
        {
            while (stack.Count > 0 && _l[stack[^1]].Indent >= _l[j].Indent) { _blockEnd[stack[^1]] = j; stack.RemoveAt(stack.Count - 1); }
            stack.Add(j);
        }
        foreach (var k in stack) _blockEnd[k] = _l.Length;
    }

    public static void Analyze(string path, string text, Collector c, QualityLimits limits, CancellationToken ct)
    {
        _ = limits;
        var lx = PyLexer.Lex(text, ct);
        new PyRules(path, text, lx, c, ct).Run();
    }

    private ReadOnlySpan<char> Txt(int k) => k >= 0 && k < _s.Length ? _t.AsSpan(_s[k].Start, _s[k].End - _s[k].Start) : default;
    private bool IsName(int k, string w) => k >= 0 && k < _s.Length && _s[k].Kind == TokKind.Ident && Txt(k).SequenceEqual(w);
    private bool IsOp(int k, string w) => k >= 0 && k < _s.Length && _s[k].Kind == TokKind.Punct && Txt(k).SequenceEqual(w);
    private bool IsKind(int k, TokKind kind) => k >= 0 && k < _s.Length && _s[k].Kind == kind;

    private bool IsDef(int li) => IsName(_l[li].First, "def") || (IsName(_l[li].First, "async") && IsName(_l[li].First + 1, "def"));
    private int DefNameTok(int li) => _l[li].First + (IsName(_l[li].First, "async") ? 2 : 1);

    private bool AnyCommentBetween(int fromLine, int toLine, Func<string, bool>? pred = null)
    {
        var lo = Array.BinarySearch(_comments, new Tok(TokKind.Comment, 0, 0, fromLine, fromLine), Comparer<Tok>.Create((a, b) => a.Line.CompareTo(b.Line)));
        if (lo < 0) lo = ~lo;
        while (lo > 0 && _comments[lo - 1].Line >= fromLine) lo--;
        for (var i = lo; i < _comments.Length && _comments[i].Line <= toLine; i++)
            if (pred is null || pred(_t.Substring(_comments[i].Start, _comments[i].End - _comments[i].Start))) return true;
        return false;
    }

    private bool IsOpaqueAt(int pos)
    {
        var lo = 0; var hi = _s.Length - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >>> 1;
            if (pos < _s[mid].Start) hi = mid - 1;
            else if (pos >= _s[mid].End) lo = mid + 1;
            else return _s[mid].Start < pos && _s[mid].Kind == TokKind.String;
        }
        return AnyCommentCovering(pos);
    }

    private bool AnyCommentCovering(int pos)
    {
        var lo = 0; var hi = _comments.Length - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >>> 1;
            if (pos < _comments[mid].Start) hi = mid - 1;
            else if (pos >= _comments[mid].End) lo = mid + 1;
            else return _comments[mid].Start < pos;
        }
        return false;
    }

    private static bool IsTestPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        var file = p[(p.LastIndexOf('/') + 1)..];
        return file.StartsWith("test_", StringComparison.Ordinal) || file.EndsWith("_test.py", StringComparison.Ordinal)
            || file == "conftest.py" || p.Contains("/tests/", StringComparison.Ordinal) || p.Contains("/test/", StringComparison.Ordinal);
    }

    private static bool IsToolingPath(string path)
    {
        var p = "/" + path.Replace('\\', '/').ToLowerInvariant();
        string[] segs = ["/scripts/", "/script/", "/cli/", "/bin/", "/tools/", "/examples/", "/example/", "/management/commands/", "/benchmarks/", "/docs/", "/notebooks/"];
        foreach (var s in segs) if (p.Contains(s, StringComparison.Ordinal)) return true;
        var file = p[(p.LastIndexOf('/') + 1)..];
        return file is "__main__.py" or "manage.py" or "setup.py" or "cli.py" or "main.py";
    }

    private bool LooksLikeCli()
    {
        for (var li = 0; li < _l.Length; li++)
        {
            var f = _l[li].First;
            if ((IsName(f, "import") || IsName(f, "from")) && _s[f + 1 < _s.Length ? f + 1 : f].Kind == TokKind.Ident)
            {
                var m = Txt(f + 1);
                if (m.SequenceEqual("argparse") || m.SequenceEqual("click") || m.SequenceEqual("typer") || m.SequenceEqual("docopt") || m.SequenceEqual("fire")) return true;
            }
            if (IsName(f, "if") && IsName(f + 1, "__name__") && IsOp(f + 2, "==")) return true;
        }
        return false;
    }

    private void Run()
    {
        foreach (var cm in _comments)
        {
            var text = _t.AsSpan(cm.Start + 1, cm.End - cm.Start - 1);
            if (cm.Start == 0 && text.StartsWith("!", StringComparison.Ordinal)) continue;
            _commentLines.Add(new CommentLine(cm.Line, text.ToString(), _lines.OnlyBlankBefore(cm.Start), false));
        }
        var rules = new CommentRuleSet(Flavor.Python, PyTodo, PyCommentedCode, PyChat, PyPlaceholder, PyRepeat, PyFence);
        CommentRules.Run(_lines, _commentLines, rules, _c, _ct);
        CommentRules.Fences(_lines, IsOpaqueAt, PyFence, _c, _ct);
        foreach (var cl in _commentLines) CommentDirective(cl);

        var isTest = IsTestPath(_path);
        var cli = IsToolingPath(_path) || isTest || LooksLikeCli();

        for (var li = 0; li < _l.Length; li++)
        {
            if ((li & 0x3FFF) == 0) _ct.ThrowIfCancellationRequested();
            var f = _l[li].First;
            if (_s[f].Kind != TokKind.Ident) { CheckDecorator(li); continue; }
            var w = Txt(f);
            if (w.SequenceEqual("except")) CheckExcept(li);
            else if (w.SequenceEqual("return") || w.SequenceEqual("raise") || w.SequenceEqual("continue") || w.SequenceEqual("break")) CheckUnreachable(li);
            else if (IsDef(li)) { CheckDef(li, isTest); }
            else if (w.SequenceEqual("import") || w.SequenceEqual("from")) { /* handled in CheckImports */ }
            if (!cli && w.SequenceEqual("print") && IsOp(f + 1, "(")) _c.Report(PyPrint, _l[li].Line, "print() looks like leftover debug output.");
            if (w.SequenceEqual("breakpoint") && IsOp(f + 1, "(")) _c.Report(PyBreakpoint, _l[li].Line, "breakpoint() was left in the code.");
            if ((w.SequenceEqual("pdb") || w.SequenceEqual("ipdb") || w.SequenceEqual("pudb")) && IsOp(f + 1, ".") && IsName(f + 2, "set_trace"))
                _c.Report(PyBreakpoint, _l[li].Line, Safe.Name(w) + ".set_trace() was left in the code.");
            if (w.SequenceEqual("import") && (IsName(f + 1, "pdb") || IsName(f + 1, "ipdb") || IsName(f + 1, "pudb")))
                _c.Report(PyBreakpoint, _l[li].Line, "A debugger import was left in the code.");
        }
        CheckImports();
    }

    private void CommentDirective(CommentLine cl)
    {
        var m = TypeIgnoreRx().Match(cl.Text);
        if (m.Success && !m.Groups["rest"].Value.StartsWith('[') && !HasReason(m.Groups["rest"].Value))
            _c.Report(PyBareSuppression, cl.Line, "'type: ignore' has no error code and no reason.", "Use 'type: ignore[code]' and say why.");
        var q = NoqaRx().Match(cl.Text);
        if (q.Success && !q.Groups["rest"].Value.TrimStart().StartsWith(':') && !HasReason(q.Groups["rest"].Value))
            _c.Report(PyBareSuppression, cl.Line, "A bare 'noqa' silences every check on this line.", "Name the rule, for example 'noqa: E501', and say why.");
    }

    private static bool HasReason(string rest) =>
        rest.Trim(' ', '#', ':', '-').Split(' ', StringSplitOptions.RemoveEmptyEntries).Length >= 2;

    // ---------- except

    /// <summary>Index of the first ':' at bracket depth 0 on the line, or -1.</summary>
    private int HeaderColon(int li)
    {
        var d = 0;
        for (var k = _l[li].First; k <= _l[li].Last; k++)
        {
            if (_s[k].Kind != TokKind.Punct) continue;
            var ch = _t[_s[k].Start];
            if (_s[k].End - _s[k].Start != 1) continue;
            if (ch is '(' or '[' or '{') d++;
            else if (ch is ')' or ']' or '}') d--;
            else if (ch == ':' && d == 0) return k;
        }
        return -1;
    }

    /// <summary>The single statement of a block, as a token range, or null when there is more or less than one.</summary>
    private (int First, int Last, int LastLine)? SingleStatement(int li)
    {
        var colon = HeaderColon(li);
        if (colon < 0) return null;
        if (colon < _l[li].Last) return (colon + 1, _l[li].Last, _l[li].EndLine);
        var be = _blockEnd[li];
        if (be != li + 2) return null;
        var b = _l[li + 1];
        if (b.Indent <= _l[li].Indent) return null;
        return (b.First, b.Last, b.EndLine);
    }

    private void CheckExcept(int li)
    {
        var f = _l[li].First;
        var bare = IsOp(f + 1, ":");
        var broad = bare || ((IsName(f + 1, "Exception") || IsName(f + 1, "BaseException")) && (IsOp(f + 2, ":") || IsName(f + 2, "as")));
        if (!broad) return;
        if (TryBodyIsCleanup(li)) return;
        var st = SingleStatement(li);
        var swallowed = false;
        if (st is { } s && ((s.First == s.Last && IsName(s.First, "pass")) || (s.Last - s.First == 2 && IsOp(s.First, ".") && IsOp(s.First + 1, ".") && IsOp(s.First + 2, "."))))
            swallowed = !AnyCommentBetween(_l[li].Line, s.LastLine);
        if (bare)
            _c.Report(PyBareExcept, _l[li].Line, swallowed ? "A bare except that does nothing hides every error." : "A bare except also catches KeyboardInterrupt and SystemExit.");
        else if (swallowed)
            _c.ReportRange(PySwallowed, _l[li].Line, st!.Value.LastLine, "This except block swallows the error.");
    }

    /// <summary>True when the try block above this except only calls cleanup functions (close, kill, unlink ...).</summary>
    private bool TryBodyIsCleanup(int li)
    {
        var j = li - 1;
        while (j >= 0 && _l[j].Indent > _l[li].Indent) j--;
        if (j < 0 || !IsName(_l[j].First, "try") || _l[j].Indent != _l[li].Indent) return false;
        var calls = 0;
        var from = HeaderColon(j) is var c && c >= 0 ? c + 1 : _l[j].First;
        for (var k = from; k < _l[li].First; k++)
        {
            if (_s[k].Kind != TokKind.Ident || !IsOp(k + 1, "(")) continue;
            if (IsKeyword(Txt(k))) continue;
            calls++;
            if (!Cleanup.IsCleanupName(Txt(k))) return false;
        }
        return calls > 0;
    }

    private void CheckUnreachable(int li)
    {
        if (li + 1 >= _l.Length) return;
        var next = _l[li + 1];
        if (next.Indent != _l[li].Indent) return;
        var f = next.First;
        if (IsName(f, "else") || IsName(f, "elif") || IsName(f, "except") || IsName(f, "finally") || IsName(f, "case")) return;
        _c.Report(PyUnreachable, next.Line, $"This code follows '{Safe.Name(Txt(_l[li].First))}' and can never run.");
    }

    private void CheckDecorator(int li)
    {
        var f = _l[li].First;
        if (!IsOp(f, "@")) return;
        if ((IsName(f + 1, "pytest") && IsOp(f + 2, ".") && IsName(f + 3, "mark") && IsOp(f + 4, ".") && IsName(f + 5, "skip"))
            || (IsName(f + 1, "unittest") && IsOp(f + 2, ".") && IsName(f + 3, "skip")))
            _c.Report(PySkippedTest, _l[li].Line, "This test is skipped.");
    }

    // ---------- functions

    private void CheckDef(int li, bool isTestFile)
    {
        var nameTok = DefNameTok(li);
        if (!IsKind(nameTok, TokKind.Ident)) return;
        var name = Txt(nameTok).ToString();
        CheckMutableDefault(li, nameTok);
        var bodyEnd = _blockEnd[li];
        var inline = SingleStatement(li);
        // stub
        CheckStub(li, inline);
        CheckWrapper(li, name, nameTok, inline);
        CheckUnusedLocals(li);
        if (isTestFile && name.StartsWith("test", StringComparison.Ordinal)) CheckTestNoAssert(li, bodyEnd);
    }

    private void CheckMutableDefault(int li, int nameTok)
    {
        if (!IsOp(nameTok + 1, "(")) return;
        var d = 0;
        for (var k = nameTok + 1; k <= _l[li].Last; k++)
        {
            if (_s[k].Kind != TokKind.Punct) continue;
            var t = Txt(k);
            if (t.SequenceEqual("(") || t.SequenceEqual("[") || t.SequenceEqual("{")) d++;
            else if (t.SequenceEqual(")") || t.SequenceEqual("]") || t.SequenceEqual("}")) { d--; if (d == 0) return; }
            else if (d == 1 && t.SequenceEqual("="))
            {
                if (IsOp(k + 1, "[") || IsOp(k + 1, "{")
                    || ((IsName(k + 1, "list") || IsName(k + 1, "dict") || IsName(k + 1, "set")) && IsOp(k + 2, "(")))
                    _c.Report(PyMutableDefault, _s[k].Line, "A mutable default argument is shared between calls.");
            }
        }
    }

    private void CheckStub(int li, (int First, int Last, int LastLine)? inline)
    {
        // body is one trivial statement and a comment inside the function says it is a placeholder
        if (inline is not { } st) return;
        var trivial = false;
        if (st.First == st.Last && IsName(st.First, "pass")) trivial = true;
        else if (st.Last - st.First == 2 && IsOp(st.First, ".") && IsOp(st.First + 1, ".") && IsOp(st.First + 2, ".")) trivial = true;
        else if (IsName(st.First, "return"))
        {
            var lit = st.First + 1;
            var single = st.Last == lit && (IsName(lit, "None") || IsName(lit, "True") || IsName(lit, "False") || IsKind(lit, TokKind.Number) || IsKind(lit, TokKind.String));
            var empty = st.Last == lit + 1 && ((IsOp(lit, "[") && IsOp(lit + 1, "]")) || (IsOp(lit, "{") && IsOp(lit + 1, "}")));
            trivial = single || empty;
        }
        if (!trivial) return;
        if (AnyCommentBetween(_l[li].Line, st.LastLine, s => StubWordRx().IsMatch(s)))
            _c.Report(PyStub, _l[li].Line, "This function does nothing useful and a comment says it is a placeholder.");
    }

    private void CheckWrapper(int li, string name, int nameTok, (int First, int Last, int LastLine)? inline)
    {
        if (_l[li].Indent != 0 || !name.StartsWith('_') || name.StartsWith("__", StringComparison.Ordinal) || IsName(_l[li].First, "async")) return;
        if (inline is not { } st || !IsName(st.First, "return")) return;
        // params: ( a , b ) :
        List<string> ps = [];
        var k = nameTok + 1;
        if (!IsOp(k, "(")) return;
        k++;
        while (k <= _l[li].Last && !IsOp(k, ")"))
        {
            if (!IsKind(k, TokKind.Ident)) return;
            ps.Add(Txt(k).ToString());
            k++;
            if (IsOp(k, ",")) k++;
            else if (!IsOp(k, ")")) return;
        }
        if (ps.Count == 0 || !IsOp(k, ")") || !IsOp(k + 1, ":")) return;
        var c = st.First + 1;
        if (!IsKind(c, TokKind.Ident) || IsOp(c - 1, ".") || !IsOp(c + 1, "(")) return;
        var callee = Txt(c).ToString();
        if (callee == name) return;
        List<string> args = [];
        var q = c + 2;
        while (q <= st.Last && !IsOp(q, ")"))
        {
            if (!IsKind(q, TokKind.Ident)) return;
            args.Add(Txt(q).ToString());
            q++;
            if (IsOp(q, ",")) q++;
            else if (!IsOp(q, ")")) return;
        }
        if (q != st.Last || !args.SequenceEqual(ps, StringComparer.Ordinal)) return;
        _c.Report(PyWrapper, _l[li].Line, $"'{Safe.Name(name)}' only forwards its arguments to '{Safe.Name(callee)}'.");
    }

    private void CheckTestNoAssert(int li, int bodyEnd)
    {
        if (bodyEnd <= li + 1 && HeaderColon(li) == _l[li].Last) return;
        var first = HeaderColon(li);
        var last = bodyEnd > li + 1 ? _l[bodyEnd - 1].Last : _l[li].Last;
        var from = first >= 0 ? first + 1 : _l[li].First;
        for (var k = from; k <= last; k++)
        {
            if (_s[k].Kind != TokKind.Ident) continue;
            var w = Txt(k);
            if (w.SequenceEqual("assert") || w.SequenceEqual("with") || w.SequenceEqual("raise") || w.SequenceEqual("await") || w.SequenceEqual("yield")
                || w.SequenceEqual("try") || w.SequenceEqual("for") || w.SequenceEqual("while")) return;
            if (IsOp(k + 1, "(") && !w.SequenceEqual("print") && !IsOp(k - 1, "@")) return;
        }
        _c.Report(PyTestNoAssert, _l[li].Line, "This test never asserts anything.");
    }

    private static readonly HashSet<string> Dynamic = new(StringComparer.Ordinal) { "locals", "vars", "eval", "exec", "global", "nonlocal", "globals" };

    private void CheckUnusedLocals(int li)
    {
        if (_blockEnd[li] <= li + 1) return;
        var from = _l[li].First;
        var last = _l[_blockEnd[li] - 1].Last;
        List<int> cands = [];
        var classUntil = -1;
        for (var j = li + 1; j < _blockEnd[li]; j++)
        {
            var f = _l[j].First;
            if (IsName(f, "class")) classUntil = Math.Max(classUntil, _blockEnd[j]);
            if (j < classUntil) continue; // names assigned in a nested class body are class attributes
            if (_s[f].Kind == TokKind.Ident && IsOp(f + 1, "=") && !IsKeyword(Txt(f)) && !Txt(f).StartsWith("_", StringComparison.Ordinal)) cands.Add(f);
        }
        if (cands.Count == 0) return;
        var counts = new Dictionary<string, int>(StringComparer.Ordinal);
        var lookup = counts.GetAlternateLookup<ReadOnlySpan<char>>();
        HashSet<string>? strWords = null;
        for (var k = from; k <= last; k++)
        {
            if (_s[k].Kind != TokKind.Ident) continue;
            var span = Txt(k);
            if (Dynamic.Contains(span.ToString())) return;
            if (lookup.TryGetValue(span, out var v)) lookup[span] = v + 1;
            else counts[span.ToString()] = 1;
        }
        foreach (var k in cands)
        {
            var name = Txt(k).ToString();
            if (counts[name] != 1) continue;
            strWords ??= StringWords(from, last);
            if (strWords.Contains(name)) continue;
            _c.Report(PyUnusedLocal, _s[k].Line, $"'{Safe.Name(name)}' is assigned but never used.");
        }
    }

    private static readonly HashSet<string> Keywords = new(StringComparer.Ordinal)
    {
        "None","True","False","and","or","not","in","is","if","else","elif","for","while","return","def","class","import","from","as","with","try","except","finally","raise","pass","break","continue","lambda","yield","global","nonlocal","assert","del","async","await",
    };

    private static bool IsKeyword(ReadOnlySpan<char> w) => Keywords.Contains(w.ToString());

    private HashSet<string> StringWords(int from, int last)
    {
        HashSet<string> words = new(StringComparer.Ordinal);
        for (var k = from; k <= last; k++)
            if (_s[k].Kind == TokKind.String) AddWords(_t.AsSpan(_s[k].Start, _s[k].End - _s[k].Start), words);
        return words;
    }

    private static void AddWords(ReadOnlySpan<char> span, HashSet<string> words)
    {
        var i = 0;
        while (i < span.Length)
        {
            if (char.IsLetter(span[i]) || span[i] == '_')
            {
                var s = i;
                while (i < span.Length && (char.IsLetterOrDigit(span[i]) || span[i] == '_')) i++;
                words.Add(span[s..i].ToString());
            }
            else i++;
        }
    }

    // ---------- imports

    [GeneratedRegex(@"noqa(?<rest>.*)", O | RegexOptions.IgnoreCase)]
    private static partial Regex NoqaAnyRx();

    /// <summary>Bare noqa, or noqa with F401 among the codes.</summary>
    private static bool IsNoqaForUnused(string comment)
    {
        var m = NoqaAnyRx().Match(comment);
        if (!m.Success) return false;
        var rest = m.Groups["rest"].Value.TrimStart();
        if (!rest.StartsWith(':')) return true;
        return rest.Contains("F401", StringComparison.OrdinalIgnoreCase);
    }

    private void CheckImports()
    {
        List<(string Name, int Line, int LineIdx)> binds = [];
        var importLine = new bool[_l.Length];
        for (var li = 0; li < _l.Length; li++)
        {
            var f = _l[li].First;
            var isImport = IsName(f, "import");
            var isFrom = IsName(f, "from");
            if (!isImport && !isFrom) continue;
            importLine[li] = true;
            if (_path.EndsWith("__init__.py", StringComparison.OrdinalIgnoreCase)) continue;
            if (li > 0 && _l[li].Indent > 0 && IsName(_l[li - 1].First, "try")) continue;
            var k = f + 1;
            if (isFrom)
            {
                if (IsName(k, "__future__")) continue;
                while (k <= _l[li].Last && !IsName(k, "import")) k++;
                k++;
            }
            if (AnyCommentBetween(_l[li].Line, _l[li].EndLine, IsNoqaForUnused)) continue;
            while (k <= _l[li].Last)
            {
                if (IsOp(k, "(") || IsOp(k, ")") || IsOp(k, ",")) { k++; continue; }
                if (IsOp(k, "*")) { k++; continue; }
                if (!IsKind(k, TokKind.Ident)) { k++; continue; }
                var first = k;
                k++;
                while (IsOp(k, ".") && IsKind(k + 1, TokKind.Ident)) k += 2;
                var bound = first;
                if (IsName(k, "as") && IsKind(k + 1, TokKind.Ident)) { bound = k + 1; k += 2; }
                else if (isFrom) bound = k - 1 > first ? first : first;
                binds.Add((Txt(bound).ToString(), _s[bound].Line, li));
            }
        }
        if (binds.Count == 0) return;
        HashSet<string> used = new(StringComparer.Ordinal);
        var lineIdx = 0;
        for (var k = 0; k < _s.Length; k++)
        {
            while (lineIdx + 1 < _l.Length && _l[lineIdx].Last < k) lineIdx++;
            if (_s[k].Kind == TokKind.Ident)
            {
                if (importLine[lineIdx] && k >= _l[lineIdx].First && k <= _l[lineIdx].Last) continue;
                if (IsOp(k - 1, ".")) continue;
                used.Add(Txt(k).ToString());
            }
            else if (_s[k].Kind == TokKind.String) AddWords(_t.AsSpan(_s[k].Start, _s[k].End - _s[k].Start), used);
        }
        foreach (var cl in _commentLines) AddWords(cl.Text, used);
        foreach (var (name, line, _) in binds)
            if (!used.Contains(name))
                _c.Report(PyUnusedImport, line, $"'{Safe.Name(name)}' is imported but never used.");
    }
}
