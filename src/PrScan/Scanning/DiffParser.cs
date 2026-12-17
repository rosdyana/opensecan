using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Scanning;

public sealed record DiffLine(char Kind, int? NewLine, string Text);

public sealed record Hunk(int OldStart, int OldCount, int NewStart, int NewCount, List<DiffLine> Lines)
{
    public bool ContainsNewLine(int line) => NewCount > 0 && line >= NewStart && line < NewStart + NewCount;
}

public sealed record DiffFile(string Path, bool Binary, bool Deleted, bool UnsupportedName, List<Hunk> Hunks)
{
    public int Added => Hunks.Sum(h => h.Lines.Count(l => l.Kind == '+'));
}

/// <summary>Parses `git diff --no-renames` output. Paths come from the ---/+++ lines, which stay unambiguous with spaces.</summary>
public static partial class DiffParser
{
    public static List<DiffFile> Parse(string diff)
    {
        List<DiffFile> files = [];
        string? path = null, oldPath = null, headerPath = null;
        bool binary = false, deleted = false, unsupported = false, inFile = false;
        List<Hunk> hunks = [];
        Hunk? cur = null;
        List<DiffLine> curLines = [];
        int newLine = 0, oldLeft = 0, newLeft = 0;

        void CloseHunk()
        {
            if (cur is not null) hunks.Add(cur with { Lines = curLines });
            cur = null;
            curLines = [];
        }
        void CloseFile()
        {
            CloseHunk();
            if (inFile)
            {
                var p = path ?? oldPath ?? headerPath;
                if (p is not null) files.Add(new DiffFile(p, binary, deleted, unsupported, hunks));
            }
            path = oldPath = headerPath = null;
            binary = deleted = unsupported = false;
            hunks = [];
        }

        foreach (var raw in diff.Split('\n'))
        {
            var line = raw.EndsWith('\r') ? raw[..^1] : raw;
            if (cur is not null && (oldLeft > 0 || newLeft > 0) && line.Length > 0 && line[0] is ' ' or '+' or '-')
            {
                var kind = line[0];
                var text = line[1..];
                if (kind == ' ') { curLines.Add(new DiffLine(' ', newLine++, text)); oldLeft--; newLeft--; }
                else if (kind == '+') { curLines.Add(new DiffLine('+', newLine++, text)); newLeft--; }
                else { curLines.Add(new DiffLine('-', null, text)); oldLeft--; }
                continue;
            }
            if (cur is not null && line.StartsWith('\\')) continue; // "\ No newline at end of file"
            if (cur is not null && oldLeft == 0 && newLeft == 0) CloseHunk();
            // A context line that is empty arrives as "" only when git trimmed it; treat as blank context.
            if (cur is not null && line.Length == 0 && (oldLeft > 0 || newLeft > 0))
            {
                curLines.Add(new DiffLine(' ', newLine++, ""));
                oldLeft--; newLeft--;
                continue;
            }

            if (line.StartsWith("diff --git ", StringComparison.Ordinal))
            {
                CloseFile();
                inFile = true;
                // Binary and mode-only entries have no ---/+++ lines; fall back to the b/ side of this header.
                var bi = line.LastIndexOf(" b/", StringComparison.Ordinal);
                if (bi > 0) headerPath = line[(bi + 3)..];
            }
            else if (!inFile) continue;
            else if (line.StartsWith("deleted file mode", StringComparison.Ordinal)) deleted = true;
            else if (line.StartsWith("Binary files ", StringComparison.Ordinal) || line.StartsWith("GIT binary patch", StringComparison.Ordinal)) binary = true;
            else if (line.StartsWith("--- ", StringComparison.Ordinal) && cur is null) oldPath = Name(line[4..], "a/", ref unsupported);
            else if (line.StartsWith("+++ ", StringComparison.Ordinal) && cur is null) path = Name(line[4..], "b/", ref unsupported);
            else if (line.StartsWith("@@", StringComparison.Ordinal))
            {
                CloseHunk();
                var m = HunkHeader().Match(line);
                if (!m.Success) continue;
                var os = int.Parse(m.Groups[1].Value);
                var oc = m.Groups[2].Success ? int.Parse(m.Groups[2].Value) : 1;
                var ns = int.Parse(m.Groups[3].Value);
                var nc = m.Groups[4].Success ? int.Parse(m.Groups[4].Value) : 1;
                cur = new Hunk(os, oc, ns, nc, []);
                newLine = ns; oldLeft = oc; newLeft = nc;
            }
        }
        CloseFile();
        return files;
    }

    private static string? Name(string s, string prefix, ref bool unsupported)
    {
        s = s.TrimEnd('\t');
        if (s == "/dev/null") return null;
        // Quoted names carry escapes (tabs, quotes, non-UTF8); the reviewer skips them rather than guess.
        if (s.StartsWith('"')) { unsupported = true; return s.Trim('"'); }
        return s.StartsWith(prefix, StringComparison.Ordinal) ? s[prefix.Length..] : s;
    }

    /// <summary>The diff as the model sees it: new-side line numbers on added and context lines.</summary>
    public static string Render(DiffFile f)
    {
        var sb = new StringBuilder();
        sb.Append("### ").Append(f.Path).Append('\n');
        foreach (var h in f.Hunks) sb.Append(RenderHunk(h));
        return sb.ToString();
    }

    public static string RenderHunk(Hunk h)
    {
        var sb = new StringBuilder();
        sb.Append($"@@ new lines {h.NewStart}-{h.NewStart + Math.Max(h.NewCount, 1) - 1} @@\n");
        foreach (var l in h.Lines)
        {
            if (l.Kind == '-') sb.Append("      - ").Append(l.Text).Append('\n');
            else sb.Append(l.NewLine!.Value.ToString().PadLeft(6)).Append(' ').Append(l.Kind).Append(' ').Append(l.Text).Append('\n');
        }
        return sb.ToString();
    }

    [GeneratedRegex(@"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")]
    private static partial Regex HunkHeader();
}
