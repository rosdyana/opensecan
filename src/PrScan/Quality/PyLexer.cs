namespace PrScan.Quality;

/// <summary>A logical Python line: tokens <see cref="First"/>..<see cref="Last"/> (inclusive) of the significant list.</summary>
internal readonly record struct PyLine(int First, int Last, int Indent, int Line, int EndLine);

internal sealed class PyLexResult(List<Tok> tokens, List<Tok> comments, List<PyLine> lines)
{
    public List<Tok> Tokens { get; } = tokens;
    public List<Tok> Comments { get; } = comments;
    public List<PyLine> Lines { get; } = lines;
}

/// <summary>
/// Small Python tokenizer: names, numbers, strings (single, triple-quoted, prefixed, f-strings treated as plain
/// strings), operators and comments, grouped into logical lines with their indentation. Linear time, no recursion,
/// never throws on broken input. Unterminated single-quoted strings end at the line break.
/// </summary>
internal static class PyLexer
{
    public static PyLexResult Lex(string t, CancellationToken ct)
    {
        List<Tok> toks = [], comments = [];
        List<PyLine> lines = [];
        var n = t.Length;
        int i = 0, line = 1, depth = 0, curFirst = -1, curIndent = 0, curStartLine = 0;
        var lineStart = true;
        var guard = 0;

        void CloseLine(int endLine)
        {
            if (curFirst >= 0 && toks.Count > curFirst) lines.Add(new PyLine(curFirst, toks.Count - 1, curIndent, curStartLine, endLine));
            curFirst = -1;
        }

        while (i < n)
        {
            if ((++guard & 0x3FFF) == 0) ct.ThrowIfCancellationRequested();
            if (lineStart && depth == 0)
            {
                var col = 0; var j = i;
                while (j < n)
                {
                    if (t[j] == ' ') col++;
                    else if (t[j] == '\t') col = (col / 8 + 1) * 8;
                    else if (t[j] == '\f') col = 0;
                    else break;
                    j++;
                }
                if (j >= n) { i = n; break; }
                var c0 = t[j];
                if (c0 == '\n') { line++; i = j + 1; continue; }
                if (c0 == '\r') { i = j + 1; continue; }
                if (c0 == '#')
                {
                    var e = t.IndexOf('\n', j);
                    if (e < 0) e = n;
                    comments.Add(new Tok(TokKind.Comment, j, e, line, line));
                    i = e;
                    continue;
                }
                curIndent = col; curFirst = toks.Count; curStartLine = line;
                i = j; lineStart = false;
                continue;
            }

            var c = t[i];
            switch (c)
            {
                case '\n':
                    line++; i++;
                    if (depth == 0) { CloseLine(line - 1); lineStart = true; }
                    continue;
                case ' ' or '\t' or '\r' or '\f':
                    i++; continue;
                case '\\':
                    if (i + 1 < n && t[i + 1] == '\n') { line++; i += 2; }
                    else if (i + 2 < n && t[i + 1] == '\r' && t[i + 2] == '\n') { line++; i += 3; }
                    else i++;
                    continue;
                case '#':
                    {
                        var e = t.IndexOf('\n', i);
                        if (e < 0) e = n;
                        comments.Add(new Tok(TokKind.Comment, i, e, line, line));
                        i = e;
                        continue;
                    }
            }

            var s = i; var sl = line;
            if (c is '"' or '\'')
            {
                i = ScanString(t, i, ref line);
                toks.Add(new Tok(TokKind.String, s, i, sl, line));
                continue;
            }
            if (char.IsLetter(c) || c == '_' || char.IsSurrogate(c))
            {
                i++;
                while (i < n && (char.IsLetterOrDigit(t[i]) || t[i] == '_' || char.IsSurrogate(t[i]))) i++;
                if (i - s <= 2 && i < n && t[i] is '"' or '\'' && IsStringPrefix(t.AsSpan(s, i - s)))
                {
                    i = ScanString(t, i, ref line);
                    toks.Add(new Tok(TokKind.String, s, i, sl, line));
                }
                else toks.Add(new Tok(TokKind.Ident, s, i, sl, sl));
                continue;
            }
            if (char.IsAsciiDigit(c) || (c == '.' && i + 1 < n && char.IsAsciiDigit(t[i + 1])))
            {
                i++;
                while (i < n)
                {
                    var d = t[i];
                    if (char.IsLetterOrDigit(d) || d is '_' or '.') i++;
                    else if (d is '+' or '-' && t[i - 1] is 'e' or 'E' && !(t[s] == '0' && s + 1 < n && t[s + 1] is 'x' or 'X')) i++;
                    else break;
                }
                toks.Add(new Tok(TokKind.Number, s, i, sl, sl));
                continue;
            }
            if (c is '(' or '[' or '{') depth++;
            else if (c is ')' or ']' or '}' && depth > 0) depth--;
            i++;
            if (i < n)
            {
                var d = t[i];
                if ((d == '=' && c is '=' or '!' or '<' or '>' or '+' or '-' or '*' or '/' or '%' or '&' or '|' or '^' or '@' or ':')
                    || (c == '-' && d == '>') || (c == '*' && d == '*') || (c == '/' && d == '/') || (c == '<' && d == '<') || (c == '>' && d == '>'))
                    i++;
            }
            toks.Add(new Tok(TokKind.Punct, s, i, sl, sl));
        }
        CloseLine(line);
        return new PyLexResult(toks, comments, lines);
    }

    private static bool IsStringPrefix(ReadOnlySpan<char> p)
    {
        foreach (var ch in p) if (!(ch is 'r' or 'R' or 'b' or 'B' or 'u' or 'U' or 'f' or 'F')) return false;
        return true;
    }

    /// <summary>Scans a string whose opening quote is at <paramref name="i"/>; returns the end offset.</summary>
    private static int ScanString(string t, int i, ref int line)
    {
        var n = t.Length;
        var q = t[i];
        if (i + 2 < n && t[i + 1] == q && t[i + 2] == q)
        {
            var j = i + 3;
            while (j < n)
            {
                var d = t[j];
                if (d == '\\') { if (j + 1 < n && t[j + 1] == '\n') line++; j += 2; continue; }
                if (d == '\n') line++;
                if (d == q && j + 2 < n && t[j + 1] == q && t[j + 2] == q) return j + 3;
                j++;
            }
            return n;
        }
        var k = i + 1;
        while (k < n)
        {
            var d = t[k];
            if (d == '\\') { if (k + 1 < n && t[k + 1] == '\n') line++; k = Math.Min(n, k + 2); continue; }
            if (d == q) return k + 1;
            if (d == '\n') return k;
            k++;
        }
        return n;
    }
}
