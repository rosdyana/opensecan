using System.Text.RegularExpressions;

namespace PrScan.Quality;

internal enum Flavor { CLike, Python }

/// <summary>The rule instances a language uses for the shared comment checks.</summary>
internal sealed record CommentRuleSet(
    Flavor Flavor, QualityRule Todo, QualityRule CommentedCode, QualityRule Chat, QualityRule Placeholder,
    QualityRule Repeat, QualityRule Fence);

/// <summary>
/// Checks that only look at comments, shared by all languages. Comment text is never copied into a message.
/// All regular expressions are non-backtracking, so run time is linear in the comment size.
/// </summary>
internal static partial class CommentRules
{
    private const RegexOptions O = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    private const RegexOptions OI = O | RegexOptions.IgnoreCase;

    [GeneratedRegex(@"\b(?:TODO|FIXME|XXX|HACK)\b", O)]
    private static partial Regex TodoRx();

    [GeneratedRegex(@"#\d+|\b[A-Z][A-Z0-9]{1,9}-\d+\b|https?://", O)]
    private static partial Regex RefRx();

    private static readonly Regex[] Chat =
    [
        new(@"^\s*(?:certainly|sure|absolutely|of course)[!,]", OI),
        new(@"\bhere(?:['’]s| is| are) (?:the|an?|your) (?:updated|revised|fixed|complete|full|modified|refactored|corrected|final|improved)\b", OI),
        new(@"\bas an ai\b", OI),
        new(@"\blet me know if\b", OI),
        new(@"\bhope (?:this|that) helps\b", OI),
        new(@"\bi(?:['’]ve| have) (?:updated|refactored|fixed|rewritten|modified) (?:the|this|your)\b", OI),
    ];

    private static readonly Regex[] Placeholders =
    [
        new(@"\b(?:rest|remainder) of (?:the |your |this )?(?:existing |previous |original |current )?(?:code|file|implementation|function|class|method|logic)\b.{0,25}\b(?:here|unchanged|remains|omitted|same|goes|stays|as before|as is)\b", OI),
        new(@"\b(?:existing|previous|original|your|other|remaining) (?:code|implementation|methods|functions|logic) (?:here|goes here|remains|unchanged|omitted)\b", OI),
        new(@"\.\.\.\s*(?:existing|rest|remaining|other|previous|same)\b", OI),
        new(@"\b(?:existing|rest of|remaining|other) (?:code|methods|functions|imports|fields|properties|content|lines)\s*\.\.\.", OI),
        new(@"\bin (?:a|the) real (?:implementation|world|application|app|scenario|project|system|production)\b", OI),
        new(@"\bin production,? (?:you|we) (?:would|should|might)\b", OI),
        new(@"\b(?:omitted|skipped|removed) for (?:brevity|simplicity)\b", OI),
        new(@"\b(?:implementation|logic|code) (?:goes|would go|omitted|left) here\b", OI),
        new(@"\badd your (?:code|logic|implementation)\b.{0,20}\bhere\b", OI),
        new(@"\bplaceholder (?:implementation|code|logic)\b", OI),
        new(@"\bplaceholder for (?:the )?(?:real|actual|final|proper)\b", OI),
        new(@"\bthis is a (?:simplified|placeholder|dummy|mock) (?:version|implementation|example)\b", OI),
    ];

    // C-like code lines (after the comment marker is removed and the line trimmed)
    private static readonly Regex[] CLikeStrong =
    [
        new(@"^(?:if|for|foreach|while|switch|catch)\s*\(.*[){;]$", O),
        new(@"^(?:else|try|finally|do)\s*\{?$", O),
        new(@"^\}\s*(?:else|catch|finally)\b.*$", O),
        new(@"^(?:const|let|var|function|class|import|export|using|public|private|protected|internal|static|async|await|return|throw|new|namespace)\b.*[;{(,=]$", O),
        new(@"^(?:return|break|continue|throw)\b.*;$", O),
        new(@"^[\w$.\[\]]+(?:<[\w,\s<>]*>)?\(.*\)\s*;?$", O),
        new(@"^[\w$.\[\]]+\s*(?:=|\+=|-=|\*=)[^=].*;$", O),
        new(@"^[\w$.\[\]]+(?:\+\+|--);$", O),
    ];

    private static readonly Regex CLikeWeak = new(@"^(?:[{}()\[\],;]+|\}\s*else\s*\{?)$", O);

    private static readonly Regex[] PyStrong =
    [
        new(@"^(?:import|from)\s+[\w.]+(?:\s+import\s+.+|\s+as\s+\w+)?$", O),
        new(@"^(?:async\s+)?(?:def|class)\s+\w+.*:$", O),
        new(@"^(?:if|elif|for|while|with|try|except|else|finally)\b.*:$", O),
        new(@"^(?:return|raise|yield|assert|del)\b.*[(\[=].*$", O),
        new(@"^(?:return|raise)\s+[\w.]+$", O),
        new(@"^[\w.\[\]'""]+\s*(?:=|\+=|-=)\s*\S.*$", O),
        new(@"^[\w.]+\(.*\)$", O),
        new(@"^@\w[\w.]*(?:\(.*\))?$", O),
    ];

    private static readonly Regex PyIgnoreDirective = new(@"^(?:noqa|type:|pylint|pragma|fmt:|isort|-\*-|!/|mypy|pyright)", OI);

    private static readonly HashSet<string> Stop = new(StringComparer.Ordinal)
    {
        "the","a","an","to","of","in","on","for","and","with","from","is","are","this","that","we","it","our","then","now",
        "set","get","return","returns","call","calls","create","creates","initialize","initializes","init","loop","iterate",
        "increment","decrement","add","adds","check","checks","if","define","declare","import","assign","update","print",
        "log","list","new","variable","function","method","class","constant","be","as","by","at","up",
    };

    private static readonly HashSet<string> ReasonWords = new(StringComparer.Ordinal)
    {
        "because","why","so","since","otherwise","workaround","hack","note","must","should","needed","required","avoid",
        "prevent","ensure","until","unless","else","but","however","due","fix","bug","issue","todo","only","not","dont","cannot",
    };

    public static void Run(LineIndex lines, IReadOnlyList<CommentLine> comments, CommentRuleSet rules, Collector c, CancellationToken ct)
    {
        // line-level checks
        foreach (var cm in comments)
        {
            ct.ThrowIfCancellationRequested();
            if (cm.Text.Length == 0) continue;
            var text = cm.Text;
            if (TodoRx().IsMatch(text) && !RefRx().IsMatch(text))
                c.Report(rules.Todo, cm.Line, "This TODO has no ticket or issue reference.");
            foreach (var rx in Chat)
                if (rx.IsMatch(text)) { c.Report(rules.Chat, cm.Line, "This comment reads like pasted conversation text."); break; }
            var placeholder = false;
            foreach (var rx in Placeholders)
                if (rx.IsMatch(text)) { placeholder = true; break; }
            if (!placeholder && !cm.Doc && cm.Standalone && text.Trim() is "..." or "…") placeholder = true;
            if (placeholder) c.Report(rules.Placeholder, cm.Line, "This comment stands in for code that is missing.");
        }

        CommentedCode(comments, rules, c, ct);
        Repeats(lines, comments, rules, c, ct);
    }

    private static List<(int First, int Last, List<string> Texts)> Blocks(IReadOnlyList<CommentLine> comments)
    {
        List<(int, int, List<string>)> blocks = [];
        var curFirst = -1; var curLast = -1; List<string>? cur = null;
        foreach (var cm in comments)
        {
            if (!cm.Standalone || cm.Doc) { Flush(); continue; }
            if (cur is not null && cm.Line == curLast) { cur.Add(cm.Text); continue; }
            if (cur is null || cm.Line != curLast + 1) { Flush(); cur = []; curFirst = cm.Line; }
            cur.Add(cm.Text);
            curLast = cm.Line;
        }
        Flush();
        return blocks;

        void Flush()
        {
            if (cur is not null) blocks.Add((curFirst, curLast, cur));
            cur = null;
        }
    }

    private static void CommentedCode(IReadOnlyList<CommentLine> comments, CommentRuleSet rules, Collector c, CancellationToken ct)
    {
        foreach (var (first, last, texts) in Blocks(comments))
        {
            ct.ThrowIfCancellationRequested();
            if (texts.Count < 2 || texts.Count > 2000) continue;
            int strong = 0, weak = 0, nonEmpty = 0;
            foreach (var raw in texts)
            {
                var t = raw.Trim();
                if (t.Length == 0) continue;
                nonEmpty++;
                if (t.Length > 300) continue;
                var kind = Classify(t, rules.Flavor);
                if (kind == 2) strong++; else if (kind == 1) weak++;
            }
            if (strong >= 2 && (strong + weak) * 10 >= nonEmpty * 7)
                c.ReportRange(rules.CommentedCode, first, last, $"This comment block looks like commented-out code ({last - first + 1} lines).");
        }
    }

    /// <summary>0 = not code, 1 = weak code (brace or bracket only), 2 = strong code.</summary>
    private static int Classify(string t, Flavor flavor)
    {
        if (flavor == Flavor.Python)
        {
            if (PyIgnoreDirective.IsMatch(t)) return 0;
            foreach (var rx in PyStrong) if (rx.IsMatch(t)) return 2;
            return 0;
        }
        foreach (var rx in CLikeStrong) if (rx.IsMatch(t)) return 2;
        return CLikeWeak.IsMatch(t) ? 1 : 0;
    }

    private static void Repeats(LineIndex lines, IReadOnlyList<CommentLine> comments, CommentRuleSet rules, Collector c, CancellationToken ct)
    {
        var commentLines = new HashSet<int>();
        foreach (var cm in comments) commentLines.Add(cm.Line);
        var count = 0;
        var firstAdded = -1;
        foreach (var cm in comments)
        {
            ct.ThrowIfCancellationRequested();
            if (!cm.Standalone || cm.Doc || cm.Text.Length is 0 or > 120) continue;
            if (commentLines.Contains(cm.Line - 1) || commentLines.Contains(cm.Line + 1)) continue;
            var next = cm.Line + 1;
            if (IsSeparator(cm.Text) || (cm.Line + 1 <= lines.Count && lines.Line(cm.Line + 1).IsWhiteSpace())) continue;
            while (next <= lines.Count && lines.Line(next).IsWhiteSpace()) next++;
            if (next > lines.Count || next > cm.Line + 2 || commentLines.Contains(next)) continue;
            if (!RepeatsCode(cm.Text, lines.Line(next))) continue;
            count++;
            if (firstAdded < 0 && c.IsAdded(cm.Line)) firstAdded = cm.Line;
        }
        if (count >= 2 && firstAdded > 0)
            c.Report(rules.Repeat, firstAdded, $"{count} comments in this file only restate the code below them.");
    }

    /// <summary>Section separators and banners such as "# ------- assets".</summary>
    private static bool IsSeparator(string text)
    {
        var run = 0;
        foreach (var ch in text)
        {
            if (ch is '-' or '=' or '#' or '*' or '~' or '_' or '+') { if (++run >= 3) return true; }
            else run = 0;
        }
        return false;
    }

    private static bool RepeatsCode(string comment, ReadOnlySpan<char> codeLine)
    {
        var words = SplitWords(comment.AsSpan(), camel: false);
        if (words.Count < 2 || words.Count > 8) return false;
        foreach (var w in words) if (ReasonWords.Contains(w)) return false;
        var rest = words.Where(w => !Stop.Contains(w)).ToList();
        if (rest.Count == 0) return false;
        var code = new HashSet<string>(SplitWords(codeLine, camel: true), StringComparer.Ordinal);
        return rest.All(w => code.Contains(w) || code.Contains(Stem(w)) || code.Any(x => Stem(x) == Stem(w)));
    }

    private static string Stem(string w)
    {
        if (w.Length > 5 && w.EndsWith("ing", StringComparison.Ordinal)) return w[..^3];
        if (w.Length > 4 && w.EndsWith("ed", StringComparison.Ordinal)) return w[..^2];
        if (w.Length > 3 && w.EndsWith('s')) return w[..^1];
        return w;
    }

    private static List<string> SplitWords(ReadOnlySpan<char> s, bool camel)
    {
        List<string> words = [];
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i <= s.Length; i++)
        {
            var ch = i < s.Length ? s[i] : ' ';
            var boundary = !char.IsLetter(ch);
            if (!boundary && camel && sb.Length > 0 && char.IsUpper(ch) && char.IsLower(s[i - 1])) { Add(); }
            if (boundary) { Add(); continue; }
            sb.Append(char.ToLowerInvariant(ch));
        }
        Add();
        return words;

        void Add()
        {
            if (sb.Length > 0) words.Add(sb.ToString());
            sb.Clear();
        }
    }

    /// <summary>All identifier-like words in the comments.</summary>
    public static HashSet<string> Words(IEnumerable<CommentLine> comments)
    {
        HashSet<string> words = new(StringComparer.Ordinal);
        foreach (var cm in comments)
        {
            var span = cm.Text.AsSpan();
            var i = 0;
            while (i < span.Length)
            {
                if (char.IsLetter(span[i]) || span[i] is '_' or '$')
                {
                    var s = i;
                    while (i < span.Length && (char.IsLetterOrDigit(span[i]) || span[i] is '_' or '$')) i++;
                    words.Add(span[s..i].ToString());
                }
                else i++;
            }
        }
        return words;
    }

    /// <summary>Lines like ``` or ```js that are not inside a string or comment.</summary>
    public static void Fences(LineIndex lines, Func<int, bool> isOpaqueAt, QualityRule rule, Collector c, CancellationToken ct)
    {
        foreach (var line in c.Added)
        {
            if (line < 1 || line > lines.Count) continue;
            ct.ThrowIfCancellationRequested();
            var span = lines.Line(line);
            var t = span.TrimStart();
            if (!t.StartsWith("```", StringComparison.Ordinal)) continue;
            var rest = t[3..].TrimEnd();
            if (rest.Length > 20 || !rest.ToString().All(ch => char.IsLetterOrDigit(ch) || ch is '+' or '#' or '-')) continue;
            var pos = lines.StartOf(line) + (span.Length - t.Length);
            if (isOpaqueAt(pos)) continue;
            c.Report(rule, line, "A Markdown code fence was left in the source.");
        }
    }
}
