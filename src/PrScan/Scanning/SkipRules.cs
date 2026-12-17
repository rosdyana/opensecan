using System.Text.RegularExpressions;

namespace PrScan.Scanning;

public sealed record Skipped(string Path, string Reason);

/// <summary>Decides which changed files are reviewed. Every skip is recorded with its reason.</summary>
public static class SkipRules
{
    /// <summary>Why a changed file is not reviewed, or null when it is. Works from the cheap listing, before any diff text exists.</summary>
    public static string? Reason(string path, bool binary, bool deleted, int added, int removed, IReadOnlyList<Regex> globs, IReadOnlyList<string> globText)
    {
        if (binary) return "binary file";
        if (deleted) return "deleted file";
        for (var i = 0; i < globs.Count; i++)
            if (globs[i].IsMatch(path)) return $"matches skip pattern {globText[i]}";
        if (added == 0 && removed == 0) return "no textual changes";
        if (added == 0) return "deletions only";
        return null;
    }

    public static (List<DiffFile> Kept, List<Skipped> Skipped) Apply(IEnumerable<DiffFile> files, IReadOnlyList<string> globs)
    {
        var rx = globs.Select(ToRegex).ToList();
        List<DiffFile> kept = [];
        List<Skipped> skipped = [];
        foreach (var f in files)
        {
            var reason = f.UnsupportedName ? "unsupported file name"
                : Reason(f.Path, f.Binary, f.Deleted, f.Hunks.Count == 0 ? 0 : f.Added, f.Hunks.Count == 0 ? 0 : 1, rx, globs);
            if (f.Hunks.Count == 0 && reason is null) reason = "no textual changes";
            if (reason is null) kept.Add(f); else skipped.Add(new(f.Path, reason));
        }
        return (kept, skipped);
    }

    /// <summary>`*` stays inside a folder, `**` crosses folders, `?` is one character. A pattern without '/' matches the file name at any depth.</summary>
    public static Regex ToRegex(string glob)
    {
        var sb = new System.Text.StringBuilder("^");
        if (!glob.Contains('/')) sb.Append("(?:.*/)?");
        for (var i = 0; i < glob.Length; i++)
        {
            var c = glob[i];
            if (c == '*')
            {
                if (i + 1 < glob.Length && glob[i + 1] == '*')
                {
                    i++;
                    if (i + 1 < glob.Length && glob[i + 1] == '/') { i++; sb.Append("(?:.*/)?"); }
                    else sb.Append(".*");
                }
                else sb.Append("[^/]*");
            }
            else if (c == '?') sb.Append("[^/]");
            else sb.Append(Regex.Escape(c.ToString()));
        }
        sb.Append('$');
        return new Regex(sb.ToString(), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    }
}
