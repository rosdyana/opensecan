namespace PrScan.Quality;

internal enum TokKind : byte { Ident, Number, Punct, String, Template, Regex, Comment, JsxText }

/// <summary>A token with its offsets and 1-based start and end lines. Comments are tokens too.</summary>
internal readonly record struct Tok(TokKind Kind, int Start, int End, int Line, int EndLine);

/// <summary>
/// Small JavaScript/TypeScript tokenizer. It only separates code, comments, strings, template literals (with nested
/// expressions), regex literals and JSX text; it does not build a tree. It runs in linear time, never throws on
/// broken input, and uses an explicit mode stack instead of recursion. Unterminated strings and regexes end at the
/// line break so one mistake cannot swallow the rest of the file.
/// </summary>
internal sealed class JsLexer
{
    private const byte Brace = 1, TplText = 2, TplExpr = 3, JsxChildren = 4, JsxOpen = 5, JsxClose = 6, JsxExpr = 7;

    private readonly string _t;
    private readonly bool _jsx;
    private readonly int _maxDepth;
    private readonly CancellationToken _ct;
    private readonly List<Tok> _toks = [];
    private readonly List<byte> _stack = [];
    private int _i, _line = 1, _noRegexUntil = -1;

    private JsLexer(string text, bool jsx, int maxDepth, CancellationToken ct)
    {
        _t = text; _jsx = jsx; _maxDepth = maxDepth; _ct = ct;
    }

    /// <summary>Tokenizes <paramref name="text"/>. Throws <see cref="NotAnalyzedException"/> only for absurd nesting.</summary>
    public static List<Tok> Lex(string text, bool jsx, int maxDepth, CancellationToken ct)
    {
        var lx = new JsLexer(text, jsx, maxDepth, ct);
        lx.Run();
        return lx._toks;
    }

    private void Add(TokKind kind, int start, int end, int startLine) => _toks.Add(new Tok(kind, start, end, startLine, _line));

    private void Push(byte mode)
    {
        if (_stack.Count >= _maxDepth * 10) throw new NotAnalyzedException("nesting too deep");
        _stack.Add(mode);
    }

    private void Pop() => _stack.RemoveAt(_stack.Count - 1);

    private void Run()
    {
        var n = _t.Length;
        if (n >= 2 && _t[0] == '#' && _t[1] == '!')
        {
            var e = _t.IndexOf('\n');
            if (e < 0) e = n;
            Add(TokKind.Comment, 0, e, 1);
            _i = e;
        }
        var guard = 0;
        while (_i < n)
        {
            if ((++guard & 0x3FFF) == 0) _ct.ThrowIfCancellationRequested();
            var mode = _stack.Count == 0 ? (byte)0 : _stack[^1];
            switch (mode)
            {
                case TplText: LexTemplate(_i, _line); break;
                case JsxChildren: LexJsxChildren(); break;
                case JsxOpen:
                case JsxClose: LexJsxTag(mode); break;
                default: LexCode(); break;
            }
        }
    }

    private bool SkipWhitespace(char c)
    {
        if (c == '\n') { _line++; _i++; return true; }
        if (c is ' ' or '\t' or '\r' || char.IsWhiteSpace(c) || c == '\uFEFF') { _i++; return true; }
        return false;
    }

    private bool LexComment()
    {
        var t = _t;
        if (t[_i] != '/' || _i + 1 >= t.Length) return false;
        var s = _i; var sl = _line;
        if (t[_i + 1] == '/')
        {
            var e = t.IndexOf('\n', _i);
            if (e < 0) e = t.Length;
            _i = e;
            Add(TokKind.Comment, s, e, sl);
            return true;
        }
        if (t[_i + 1] == '*')
        {
            var e = t.IndexOf("*/", _i + 2, StringComparison.Ordinal);
            var end = e < 0 ? t.Length : e + 2;
            for (var k = _i; k < end; k++) if (t[k] == '\n') _line++;
            _i = end;
            Add(TokKind.Comment, s, end, sl);
            return true;
        }
        return false;
    }

    private Tok? Prev => _toks.Count == 0 ? null : LastSignificant();

    private Tok? LastSignificant()
    {
        for (var k = _toks.Count - 1; k >= 0; k--)
            if (_toks[k].Kind != TokKind.Comment) return _toks[k];
        return null;
    }

    private static readonly HashSet<string> RegexKeywords = new(StringComparer.Ordinal)
    {
        "return","typeof","instanceof","in","of","new","delete","void","throw","case","do","else","yield","await",
    };

    private bool RegexAllowed()
    {
        var p = Prev;
        if (p is null) return true;
        var tk = p.Value;
        switch (tk.Kind)
        {
            case TokKind.Punct:
                var last = _t[tk.End - 1];
                if (last is ')' or ']' or '}') return false;
                if (last is '+' or '-' && tk.End - tk.Start == 1 && tk.Start > 0 && _t[tk.Start - 1] == last) return false;
                return true;
            case TokKind.Ident:
                return RegexKeywords.Contains(_t.Substring(tk.Start, tk.End - tk.Start));
            default:
                return false;
        }
    }

    private bool JsxStartAllowed()
    {
        var p = Prev;
        if (p is null) return true;
        var tk = p.Value;
        if (tk.Kind == TokKind.Punct)
        {
            var last = _t[tk.End - 1];
            return last is '(' or ',' or '=' or ':' or '[' or '{' or ';' or '!' or '&' or '|' or '?' or '>' && IsArrowOrOperator(tk);
        }
        if (tk.Kind == TokKind.Ident)
        {
            var w = _t.AsSpan(tk.Start, tk.End - tk.Start);
            return w.SequenceEqual("return") || w.SequenceEqual("default") || w.SequenceEqual("yield") || w.SequenceEqual("await");
        }
        return false;
    }

    private bool IsArrowOrOperator(Tok tk) => _t[tk.End - 1] != '>' || (tk.End - tk.Start == 2 && _t[tk.Start] == '=');

    private static bool IdentStart(char c) => char.IsLetter(c) || c is '_' or '$' || char.IsSurrogate(c);
    private static bool IdentPart(char c) => char.IsLetterOrDigit(c) || c is '_' or '$' || char.IsSurrogate(c);

    private void LexCode()
    {
        var t = _t;
        var c = t[_i];
        if (SkipWhitespace(c)) return;
        if (c == '/' && LexComment()) return;
        var s = _i; var sl = _line;

        if (IdentStart(c) || (c == '\\' && _i + 1 < t.Length && t[_i + 1] == 'u'))
        {
            _i++;
            while (_i < t.Length && (IdentPart(t[_i]) || t[_i] == '\\')) _i++;
            Add(TokKind.Ident, s, _i, sl);
            return;
        }
        if (char.IsAsciiDigit(c) || (c == '.' && _i + 1 < t.Length && char.IsAsciiDigit(t[_i + 1])))
        {
            _i++;
            while (_i < t.Length)
            {
                var d = t[_i];
                if (char.IsLetterOrDigit(d) || d == '_' || d == '.') _i++;
                else if ((d is '+' or '-') && t[_i - 1] is 'e' or 'E' && !(t[s] == '0' && s + 1 < t.Length && t[s + 1] is 'x' or 'X')) _i++;
                else break;
            }
            // "1..toString" or "a.b" after digits: stop at a second dot followed by a letter is not needed for tokenizing
            Add(TokKind.Number, s, _i, sl);
            return;
        }
        if (c is '\'' or '"')
        {
            _i++;
            while (_i < t.Length)
            {
                var d = t[_i];
                if (d == '\\') { if (_i + 1 < t.Length && t[_i + 1] == '\n') _line++; _i = Math.Min(t.Length, _i + 2); continue; }
                if (d == c) { _i++; break; }
                if (d == '\n') break;
                _i++;
            }
            Add(TokKind.String, s, _i, sl);
            return;
        }
        if (c == '`')
        {
            Push(TplText);
            _i++;
            LexTemplate(s, sl);
            return;
        }
        if (c == '{')
        {
            Push(Brace);
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            return;
        }
        if (c == '}')
        {
            var top = _stack.Count == 0 ? (byte)0 : _stack[^1];
            if (top == TplExpr)
            {
                Pop();
                _i++;
                LexTemplate(s, sl);
                return;
            }
            if (top is Brace or JsxExpr) Pop();
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            return;
        }
        if (c == '/')
        {
            if (s >= _noRegexUntil && RegexAllowed() && TryLexRegex()) return;
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            return;
        }
        if (c == '<' && _jsx && _i + 1 < t.Length && (IdentStart(t[_i + 1]) || t[_i + 1] == '>') && JsxStartAllowed())
        {
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            Push(JsxOpen);
            return;
        }
        if (c == '=' && _i + 1 < t.Length && t[_i + 1] == '>')
        {
            _i += 2;
            Add(TokKind.Punct, s, _i, sl);
            return;
        }
        _i++;
        Add(TokKind.Punct, s, _i, sl);
    }

    private bool TryLexRegex()
    {
        var t = _t;
        var s = _i;
        var j = _i + 1;
        var inClass = false;
        while (j < t.Length)
        {
            var d = t[j];
            if (d == '\n') { _noRegexUntil = j; return false; }
            if (d == '\\') { j += 2; continue; }
            if (d == '[') inClass = true;
            else if (d == ']') inClass = false;
            else if (d == '/' && !inClass) break;
            j++;
        }
        if (j >= t.Length) { _noRegexUntil = t.Length; return false; }
        if (j == s + 1) return false; // "//" is handled as a comment before; empty regex is invalid
        j++;
        while (j < t.Length && char.IsAsciiLetter(t[j])) j++;
        _i = j;
        Add(TokKind.Regex, s, j, _line);
        return true;
    }

    /// <summary>Scans template text from <paramref name="start"/>; <c>_i</c> sits after the opening quote or brace.</summary>
    private void LexTemplate(int start, int startLine)
    {
        var t = _t;
        while (_i < t.Length)
        {
            var d = t[_i];
            if (d == '\\') { if (_i + 1 < t.Length && t[_i + 1] == '\n') _line++; _i = Math.Min(t.Length, _i + 2); continue; }
            if (d == '\n') _line++;
            if (d == '`') { _i++; Pop(); Add(TokKind.Template, start, _i, startLine); return; }
            if (d == '$' && _i + 1 < t.Length && t[_i + 1] == '{')
            {
                _i += 2;
                Add(TokKind.Template, start, _i, startLine);
                Push(TplExpr);
                return;
            }
            _i++;
        }
        Add(TokKind.Template, start, _i, startLine);
    }

    private void LexJsxChildren()
    {
        var t = _t;
        var s = _i; var sl = _line;
        while (_i < t.Length)
        {
            var d = t[_i];
            if (d == '{') break;
            if (d == '<' && _i + 1 < t.Length && (IdentStart(t[_i + 1]) || t[_i + 1] is '/' or '>')) break;
            if (d == '\n') _line++;
            _i++;
        }
        if (_i > s && !t.AsSpan(s, _i - s).IsWhiteSpace()) Add(TokKind.JsxText, s, _i, sl);
        if (_i >= t.Length) return;
        var p = _i; var pl = _line;
        if (t[_i] == '{')
        {
            _i++;
            Add(TokKind.Punct, p, _i, pl);
            Push(JsxExpr);
            return;
        }
        _i++;
        Add(TokKind.Punct, p, _i, pl);
        Push(_i < t.Length && t[_i] == '/' ? JsxClose : JsxOpen);
    }

    private void LexJsxTag(byte mode)
    {
        var t = _t;
        var c = t[_i];
        if (SkipWhitespace(c)) return;
        if (c == '/' && LexComment()) return;
        var s = _i; var sl = _line;
        if (IdentStart(c))
        {
            _i++;
            while (_i < t.Length && IdentPart(t[_i])) _i++;
            Add(TokKind.Ident, s, _i, sl);
            return;
        }
        if (c is '\'' or '"')
        {
            _i++;
            while (_i < t.Length && t[_i] != c) { if (t[_i] == '\n') _line++; _i++; }
            if (_i < t.Length) _i++;
            Add(TokKind.String, s, _i, sl);
            return;
        }
        if (c == '{')
        {
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            Push(JsxExpr);
            return;
        }
        if (c == '>')
        {
            _i++;
            Add(TokKind.Punct, s, _i, sl);
            Pop();
            if (mode == JsxOpen) Push(JsxChildren);
            else if (_stack.Count > 0 && _stack[^1] == JsxChildren) Pop();
            return;
        }
        if (c == '/' && _i + 1 < t.Length && t[_i + 1] == '>')
        {
            _i += 2;
            Add(TokKind.Punct, s, _i, sl);
            Pop();
            return;
        }
        if (c is ';' or ')' or ']' or '}' or '`')
        {
            // Not a tag after all: leave tag mode and let the code lexer deal with this character.
            Pop();
            return;
        }
        _i++;
        Add(TokKind.Punct, s, _i, sl);
    }
}
