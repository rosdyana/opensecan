using System.Text;

namespace PrScan.Quality;

/// <summary>Raised inside the analyzer when a file cannot be handled; becomes "not analyzed".</summary>
internal sealed class NotAnalyzedException(string reason) : Exception(reason);

/// <summary>Line start offsets and line text, 1-based lines, separated by '\n' (a trailing '\r' is dropped).</summary>
internal sealed class LineIndex
{
    public readonly string Text;
    private readonly int[] _starts;

    public LineIndex(string text)
    {
        Text = text;
        var list = new List<int>(Math.Max(16, text.Length / 32)) { 0 };
        var i = 0;
        while ((i = text.IndexOf('\n', i)) >= 0) { i++; list.Add(i); }
        _starts = [.. list];
    }

    public int Count => _starts.Length;

    public int LineOf(int pos)
    {
        var idx = Array.BinarySearch(_starts, pos);
        return (idx >= 0 ? idx : ~idx - 1) + 1;
    }

    public int StartOf(int line) => _starts[line - 1];

    public ReadOnlySpan<char> Line(int line)
    {
        if (line < 1 || line > _starts.Length) return default;
        var s = _starts[line - 1];
        var e = line < _starts.Length ? _starts[line] - 1 : Text.Length;
        if (e > s && Text[e - 1] == '\r') e--;
        return Text.AsSpan(s, Math.Max(0, e - s));
    }

    /// <summary>True when only whitespace stands between the start of the line and <paramref name="pos"/>.</summary>
    public bool OnlyBlankBefore(int pos)
    {
        var line = LineOf(pos);
        return Text.AsSpan(_starts[line - 1], pos - _starts[line - 1]).Trim().IsEmpty;
    }
}

/// <summary>One line of a comment, with the comment markers removed.</summary>
internal readonly record struct CommentLine(int Line, string Text, bool Standalone, bool Doc);

/// <summary>Collects results for added lines only, with a cap per rule and no duplicates for one rule and line.</summary>
internal sealed class Collector(IReadOnlySet<int> added, QualityLimits limits)
{
    private readonly List<QualityResult> _results = [];
    private readonly HashSet<(string, int)> _seen = [];
    private readonly Dictionary<string, int> _perRule = [];

    public IReadOnlySet<int> Added => added;
    public List<QualityResult> Results => _results;

    /// <summary>Internal guard: a message is never longer than 400 characters and never has a line break.</summary>
    internal static string Clip(string s)
    {
        s = s.Replace('\n', ' ').Replace('\r', ' ');
        return s.Length <= 400 ? s : s[..400];
    }

    public bool IsAdded(int line) => added.Contains(line);

    /// <summary>Report on <paramref name="line"/> if it was added.</summary>
    public void Report(QualityRule rule, int line, string message, string? fix = null) =>
        ReportRange(rule, line, line, message, fix);

    /// <summary>
    /// Anchoring for multi-line constructs: the first line of the construct if it was added, otherwise the first
    /// added line inside it, otherwise nothing.
    /// </summary>
    public void ReportRange(QualityRule rule, int first, int last, string message, string? fix = null)
    {
        var line = -1;
        if (added.Contains(first)) line = first;
        else if (last > first)
        {
            if (last - first <= 2000)
            {
                for (var l = first + 1; l <= last; l++) if (added.Contains(l)) { line = l; break; }
            }
            else
            {
                foreach (var l in added) if (l > first && l <= last && (line < 0 || l < line)) line = l;
            }
        }
        if (line < 0) return;
        if (!_seen.Add((rule.Id, line))) return;
        _perRule.TryGetValue(rule.Id, out var n);
        if (n >= limits.MaxResultsPerRule) return;
        _perRule[rule.Id] = n + 1;
        _results.Add(new QualityResult(rule.Id, rule.Title, rule.Severity, rule.Kind, line, Clip(message), Clip(fix ?? rule.Fix)));
    }
}

internal static class Cleanup
{
    private static readonly string[] Prefixes =
        ["close", "abort", "dispose", "destroy", "kill", "unlink", "rm", "cancel", "remove", "disconnect", "terminate", "play"];

    /// <summary>True for call names that release or stop something; failures there are usually ignored on purpose.</summary>
    public static bool IsCleanupName(ReadOnlySpan<char> name)
    {
        foreach (var p in Prefixes)
            if (name.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}

internal static class Safe
{
    /// <summary>Single-line, short, printable text for use inside a message.</summary>
    public static string Name(ReadOnlySpan<char> s)
    {
        var sb = new StringBuilder(Math.Min(s.Length, 60));
        foreach (var c in s)
        {
            if (sb.Length >= 60) break;
            if (char.IsLetterOrDigit(c) || c is '_' or '$' or '.') sb.Append(c);
        }
        return sb.ToString();
    }

    public static bool Eq(ReadOnlySpan<char> a, string b) => a.SequenceEqual(b);
}
