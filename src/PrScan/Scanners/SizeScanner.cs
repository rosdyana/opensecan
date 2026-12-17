using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>
/// Language-neutral size heuristics: a very large file, a very long function, deep nesting and blocks that the PR adds twice. Only what the
/// PR adds, or makes clearly worse, is reported, and never above medium severity. Functions are found by braces (C-like languages) or
/// by indentation (Python); other code files only get the file and duplicate checks.
/// </summary>
public sealed class SizeScanner : IScanner
{
    public const string ScannerId = "size";
    private const int MinAddedForFunction = 10, MinGrowthForFile = 10, MaxDuplicateWindows = 2_000_000, MaxPerFile = 20, MaxStackDepth = 1000, MaxHeaderChars = 200;

    public string Id => ScannerId;
    public string Label => "size checks";

    private static readonly HashSet<string> Braces = new(StringComparer.Ordinal)
        { ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".cs", ".java", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".kt", ".kts", ".swift", ".rs", ".scala", ".php", ".dart" };
    private static readonly HashSet<string> OtherCode = new(StringComparer.Ordinal) { ".rb", ".sh", ".ps1", ".pl", ".lua" };
    private static readonly HashSet<string> NotFunction = new(StringComparer.Ordinal)
        { "if", "else", "for", "foreach", "while", "switch", "catch", "using", "lock", "try", "do", "finally", "fixed", "when", "return", "new", "await", "yield", "throw", "checked", "unchecked", "unsafe", "with" };
    private static readonly Regex FirstWord = Rx.Make(@"^[\s}]*(?<w>[A-Za-z_]+)");
    private static readonly Regex PythonDef = Rx.Make(@"^\s*(?:async\s+)?def\s+\w+");
    private static readonly Regex ImportLine = Rx.Make(@"^(?:import\b|using\b|from\b.*\bimport\b|#include\b|require\b|const\b.*\brequire\(|package\b|@import\b)");

    public async Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct)
    {
        var o = input.Options;
        List<ScannerFinding> findings = [];
        HashSet<string> unscanned = new(StringComparer.Ordinal);
        List<Skipped> skipped = [];
        Dictionary<ulong, (string File, int Line)> windows = [];
        var windowCap = false;

        foreach (var f in input.Files)
        {
            ct.ThrowIfCancellationRequested();
            if (input.SkippedByRules(f.Path)) continue;
            var ext = Path.GetExtension(f.Path).ToLowerInvariant();
            var kind = Braces.Contains(ext) ? 'b' : ext == ".py" ? 'p' : OtherCode.Contains(ext) ? 'o' : ' ';
            if (kind == ' ') continue;

            var lf = await input.Loader.LoadAsync(f, ct);
            if (lf.KeepOpen) unscanned.Add(f.Path);
            if (lf.NotScannedReason is { } why) skipped.Add(new Skipped(f.Path, $"not scanned by the size checks: {why}"));
            if (lf.Status != LoadStatus.Ok) continue;

            List<ScannerFinding> here = [];
            var lines = lf.Lines;

            if (lines.Length > o.SizeMaxFileLines && (f.Status == 'A' || f.Added - f.Removed >= MinGrowthForFile))
            {
                var first = FirstAdded(lf, 1, lines.Length);
                if (first > 0)
                    here.Add(Make(f.Path, first, "size-large-file", "low", $"File is {lines.Length} lines long (limit {o.SizeMaxFileLines})",
                        $"This file has {lines.Length} lines and this pull request makes it longer. Very large files are hard to read, review and test.",
                        "Split the file by responsibility into smaller files.", "file", lf));
            }

            if (kind == 'b')
            {
                if (!FindBraceBlocks(f.Path, lf, o.SizeMaxFunctionLines, o.SizeMaxNesting, here, ct))
                {
                    // Nesting beyond the limit: the rest of the file's blocks were not analyzed, so findings in it must stay open.
                    unscanned.Add(f.Path);
                    skipped.Add(new Skipped(f.Path, $"size checks: blocks are nested more than {MaxStackDepth} levels deep; function and nesting checks stopped here"));
                }
            }
            else if (kind == 'p') FindPythonBlocks(f.Path, lf, o.SizeMaxFunctionLines, o.SizeMaxNesting, here, ct);

            FindDuplicates(f.Path, lf, o.SizeDuplicateLines, windows, here, ref windowCap, ct);
            if (windowCap) { skipped.Add(new Skipped(f.Path, "size checks: duplicate detection stopped here because of the limit; later files were not compared")); windowCap = false; }

            findings.AddRange(FindingCap.Apply(f.Path, "size", here, MaxPerFile, skipped, unscanned));
        }
        return new ScannerResult(findings, unscanned, skipped);
    }

    /// <summary>pre[l] = number of added lines among lines 1..l (1-based), so any span is counted in O(1).</summary>
    private static int[] AddedPrefix(LoadedFile lf)
    {
        var pre = new int[lf.Lines.Length + 1];
        for (var l = 1; l <= lf.Lines.Length; l++) pre[l] = pre[l - 1] + (lf.IsAdded(l) ? 1 : 0);
        return pre;
    }

    private static int FirstAdded(LoadedFile lf, int from, int to)
    {
        for (var l = Math.Max(1, from); l <= to && l <= lf.Lines.Length; l++)
            if (lf.IsAdded(l)) return l;
        return 0;
    }

    private static ScannerFinding Make(string path, int line, string rule, string severity, string title, string body, string fix, string basis, LoadedFile lf) =>
        new(rule, severity, "maintainability", path, line, title, body, fix, SecretRedactor.RedactLine(lf.Lines[line - 1]), basis, Anchored: true);

    private static string[] Skeleton(string[] lines)
    {
        var code = FileKinds.StripComments(lines, CommentStyle.C);
        var result = new string[code.Length];
        for (var n = 0; n < code.Length; n++)
        {
            var chars = code[n].ToCharArray();
            var quote = '\0';
            for (var i = 0; i < chars.Length; i++)
            {
                var ch = chars[i];
                if (quote != '\0')
                {
                    if (ch == '\\') { chars[i] = ' '; if (i + 1 < chars.Length) chars[++i] = ' '; continue; }
                    if (ch == quote) { quote = '\0'; continue; }
                    chars[i] = ' ';
                }
                else if (ch is '"' or '\'' or '`') quote = ch;
            }
            result[n] = new string(chars);
        }
        return result;
    }

    private sealed record Frame(int Line, bool IsFunction, string Header);

    /// <summary>Returns false when the analysis stopped early because blocks were nested too deeply.</summary>
    internal static bool FindBraceBlocks(string path, LoadedFile lf, int maxFunction, int maxNesting, List<ScannerFinding> into, CancellationToken ct)
    {
        var code = Skeleton(lf.Lines);
        var pre = AddedPrefix(lf);
        var work = 0;
        List<Frame> stack = [];
        var outer = -1;
        var nestingReported = false;
        for (var i = 0; i < code.Length; i++)
        {
            if ((i & 255) == 0) ct.ThrowIfCancellationRequested();
            var text = code[i];
            for (var c = 0; c < text.Length; c++)
            {
                if ((++work & 4095) == 0) ct.ThrowIfCancellationRequested();
                if (text[c] == '{')
                {
                    if (stack.Count >= MaxStackDepth) return false;
                    var header = text[Math.Max(0, c - MaxHeaderChars)..c].Trim();
                    for (var back = 1; header.Length == 0 && back <= 2 && i - back >= 0; back++)
                    {
                        var prev = code[i - back];
                        header = prev[Math.Max(0, prev.Length - MaxHeaderChars)..].Trim();
                    }
                    var fn = LooksLikeFunction(header);
                    var depth = outer < 0 ? 0 : stack.Count - outer;
                    stack.Add(new Frame(i, fn, header));
                    if (fn && outer < 0) { outer = stack.Count - 1; nestingReported = false; }
                    else if (outer >= 0 && depth > maxNesting && !nestingReported && lf.IsAdded(i + 1))
                    {
                        nestingReported = true;
                        var head = stack[outer].Header;
                        into.Add(Make(path, i + 1, "size-deep-nesting", "low", $"Code is nested {depth} levels deep (limit {maxNesting})",
                            $"This code sits {depth} blocks deep inside one function. Deeply nested code is hard to follow and to test.",
                            "Return early, invert conditions and move inner blocks into their own functions.", "nest:" + Anchoring.NormalizeLine(Cut(head)), lf));
                    }
                }
                else if (text[c] == '}' && stack.Count > 0)
                {
                    var f = stack[^1];
                    stack.RemoveAt(stack.Count - 1);
                    if (f.IsFunction) ReportFunction(path, lf, pre, f.Line + 1, i + 1, f.Header, maxFunction, into);
                    if (stack.Count == outer) outer = -1;
                }
            }
        }
        return true;
    }

    private static bool LooksLikeFunction(string header)
    {
        if (!header.Contains('(') || !header.Contains(')')) return false;
        var m = FirstWord.Match(header);
        return !(m.Success && NotFunction.Contains(m.Groups["w"].Value));
    }

    private static void ReportFunction(string path, LoadedFile lf, int[] pre, int start, int end, string header, int max, List<ScannerFinding> into)
    {
        var len = end - start + 1;
        if (len <= max) return;
        var added = pre[end] - pre[start - 1];
        if (added < MinAddedForFunction) return;
        int line;
        if (lf.IsAdded(start)) line = start;
        else
        {
            // First l in [start, end] whose prefix count exceeds the count before start.
            int lo = start, hi = end;
            while (lo < hi) { var mid = (lo + hi) >>> 1; if (pre[mid] > pre[start - 1]) hi = mid; else lo = mid + 1; }
            line = lo;
        }
        into.Add(Make(path, line, "size-long-function", "medium", $"Function is {len} lines long (limit {max})",
            $"This function has {len} lines and this pull request adds {added} of them. Long functions do several things at once and are hard to test.",
            "Split the function into smaller functions with one job each.", "fn:" + Anchoring.NormalizeLine(Cut(header)), lf));
    }

    private static string Cut(string s) => s.Length <= 200 ? s : s[..200];

    private static int Indent(string line)
    {
        var w = 0;
        foreach (var ch in line)
        {
            if (ch == ' ') w++;
            else if (ch == '\t') w += 4;
            else break;
        }
        return w;
    }

    internal static void FindPythonBlocks(string path, LoadedFile lf, int maxFunction, int maxNesting, List<ScannerFinding> into, CancellationToken ct)
    {
        var code = FileKinds.StripComments(lf.Lines, CommentStyle.Hash);
        var pre = AddedPrefix(lf);
        var blank = new bool[code.Length];
        var indents = new int[code.Length];
        for (var i = 0; i < code.Length; i++)
        {
            if ((i & 255) == 0) ct.ThrowIfCancellationRequested();
            blank[i] = code[i].Trim().Length == 0;
            if (!blank[i]) indents[i] = Indent(code[i]);
        }

        // One pass: a def's block ends at the last non-blank line before the first later non-blank line that is not indented deeper than it.
        var ends = new int[code.Length];
        var units = new int[code.Length];
        Stack<int> open = [];
        var lastNonBlank = -1;
        var justOpened = -1;
        for (var j = 0; j < code.Length; j++)
        {
            if ((j & 255) == 0) ct.ThrowIfCancellationRequested();
            if (blank[j]) continue;
            var ind = indents[j];
            if (justOpened >= 0 && ind > indents[justOpened]) units[justOpened] = ind - indents[justOpened];
            justOpened = -1;
            while (open.Count > 0 && indents[open.Peek()] >= ind) ends[open.Pop()] = lastNonBlank;
            if (PythonDef.IsMatch(code[j])) { open.Push(j); justOpened = j; }
            lastNonBlank = j;
        }
        while (open.Count > 0) ends[open.Pop()] = lastNonBlank;

        var coveredUntil = -1;
        for (var i = 0; i < code.Length; i++)
        {
            if ((i & 255) == 0) ct.ThrowIfCancellationRequested();
            if (blank[i] || !PythonDef.IsMatch(code[i])) continue;
            var indent = indents[i];
            var end = ends[i];
            var unit = units[i];
            ReportFunction(path, lf, pre, i + 1, end + 1, code[i].Trim(), maxFunction, into);
            if (i > coveredUntil && unit > 0)
            {
                // Nesting is judged once per outermost function.
                coveredUntil = end;
                for (var k = i + 1; k <= end; k++)
                {
                    if ((k & 255) == 0) ct.ThrowIfCancellationRequested();
                    if (blank[k]) continue;
                    var depth = (indents[k] - indent) / unit - 1;
                    if (depth > maxNesting && lf.IsAdded(k + 1))
                    {
                        into.Add(Make(path, k + 1, "size-deep-nesting", "low", $"Code is nested {depth} levels deep (limit {maxNesting})",
                            $"This code sits {depth} blocks deep inside one function. Deeply nested code is hard to follow and to test.",
                            "Return early, invert conditions and move inner blocks into their own functions.", "nest:" + Anchoring.NormalizeLine(Cut(code[i].Trim())), lf));
                        break;
                    }
                }
            }
        }
    }

    private static void FindDuplicates(string path, LoadedFile lf, int n, Dictionary<ulong, (string File, int Line)> seen, List<ScannerFinding> into, ref bool capped, CancellationToken ct)
    {
        var lines = lf.Lines;
        var norm = new string[lines.Length];
        for (var i = 0; i < lines.Length; i++) norm[i] = Anchoring.NormalizeLine(lines[i]);

        // Runs of consecutive added lines; a window needs n of them.
        (string File, int Line, int Start, int Windows, ulong First)? run = null;
        var i0 = 0;
        while (i0 < lines.Length)
        {
            if (!lf.IsAdded(i0 + 1)) { i0++; continue; }
            var j = i0;
            while (j < lines.Length && lf.IsAdded(j + 1)) j++;
            // lines i0..j-1 are added
            for (var s = i0; s + n <= j; s++)
            {
                if ((s & 255) == 0) ct.ThrowIfCancellationRequested();
                if (!Meaningful(norm, s, n)) { Flush(ref run); continue; }
                var h = Hash(norm, s, n);
                if (seen.TryGetValue(h, out var src) && !(src.File == path && src.Line + n > s + 1))
                {
                    if (run is { } r && r.File == src.File && src.Line == r.Line + r.Windows && s + 1 == r.Start + r.Windows) run = r with { Windows = r.Windows + 1 };
                    else { Flush(ref run); run = (src.File, src.Line, s + 1, 1, h); }
                }
                else
                {
                    Flush(ref run);
                    if (seen.Count < MaxDuplicateWindows) seen[h] = (path, s + 1);
                    else capped = true;
                }
            }
            Flush(ref run);
            i0 = j;
        }

        void Flush(ref (string File, int Line, int Start, int Windows, ulong First)? current)
        {
            if (current is not { } r) return;
            current = null;
            var length = n + r.Windows - 1;
            var from = r.File.Replace('`', '\'');
            into.Add(Make(path, r.Start, "size-duplicate-block", "medium", $"{length} lines are copied from another place in this pull request",
                $"These {length} lines are the same as lines {r.Line}-{r.Line + length - 1} of `{from}`, which this pull request also adds. Copied code has to be fixed twice.",
                "Move the shared code into one function or module and call it from both places.", "dup:" + r.First.ToString("x16", System.Globalization.CultureInfo.InvariantCulture), lf));
        }
    }

    /// <summary>A window of mostly braces, blank lines or imports is not a copied block, just the shape of the language.</summary>
    private static bool Meaningful(string[] norm, int start, int n)
    {
        var real = 0;
        var chars = 0;
        for (var i = start; i < start + n; i++)
        {
            var l = norm[i];
            if (l.Length < 4 || ImportLine.IsMatch(l)) continue;
            real++;
            chars += l.Length;
        }
        return real >= Math.Max(4, n * 6 / 10) && chars >= 20 * n / 2;
    }

    private static ulong Hash(string[] norm, int start, int n)
    {
        var sb = new StringBuilder();
        for (var i = start; i < start + n; i++) sb.Append(norm[i]).Append('\n');
        return BitConverter.ToUInt64(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())), 0);
    }
}
