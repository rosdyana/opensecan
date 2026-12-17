using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Git;

/// <summary>Read-only view of one commit. Every method returns text for the model; failures come back as messages, not exceptions.</summary>
public interface ICodeReader
{
    Task<ToolOutput> ReadFileAsync(string? path, int? startLine, int? endLine, CancellationToken ct);
    Task<ToolOutput> SearchAsync(string? pattern, string? pathGlob, CancellationToken ct);
    Task<ToolOutput> ListDirAsync(string? path, CancellationToken ct);
}

public sealed record ToolOutput(string Text, bool IsError = false);

public sealed partial class GitCodeReader(GitService git, string repoPath, string sha) : ICodeReader
{
    public const int MaxLines = 400;
    public const int MaxMatches = 100;
    public const int MaxLineChars = 500;
    public const int MaxOutputChars = 64 * 1024;
    private const long MaxBlobBytes = 2 * 1024 * 1024;
    private static readonly TimeSpan GrepTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(30);

    private Task<GitResult> Run(string[] args, TimeSpan timeout, long cap, CancellationToken ct) =>
        git.RunAsync(["--git-dir", repoPath, .. args], null, timeout, cap, null, ct);

    public async Task<ToolOutput> ReadFileAsync(string? path, int? startLine, int? endLine, CancellationToken ct)
    {
        if (PathRules.Validate(path) is { } bad) return new($"invalid path: {bad}", true);
        if (startLine is < 1 || endLine is < 1) return new("line numbers start at 1", true);

        var entry = await LookupAsync(path!, ct);
        if (entry is null) return new("file not found at the scanned commit", true);
        if (entry.Value.Type == "tree") return new("that path is a directory; use list_dir", true);
        if (entry.Value.Type == "commit") return new("that path is a submodule and cannot be read", true);

        var blob = await Run(["cat-file", "blob", $"{sha}:{path}"], ReadTimeout, MaxBlobBytes, ct);
        if (blob.ExitCode != 0 && !blob.Truncated) return new("file could not be read", true);
        if (entry.Value.Mode == "120000") return new($"symlink to: {blob.StdoutText}");
        if (Array.IndexOf(blob.Stdout, (byte)0, 0, Math.Min(blob.Stdout.Length, 8000)) >= 0) return new("binary file, not shown", true);

        var lines = blob.StdoutText.Replace("\r\n", "\n").Split('\n');
        if (lines.Length > 0 && lines[^1].Length == 0) lines = lines[..^1];
        var from = startLine ?? 1;
        var to = Math.Min(endLine ?? int.MaxValue, from + MaxLines - 1);
        if (from > lines.Length) return new($"file has only {lines.Length} lines", true);
        to = Math.Min(to, lines.Length);

        var sb = new StringBuilder();
        sb.Append(path).Append(" lines ").Append(from).Append('-').Append(to).Append(" of ").Append(lines.Length);
        if (blob.Truncated) sb.Append(" (file cut at 2 MB)");
        sb.Append('\n');
        for (var i = from; i <= to; i++)
        {
            var text = lines[i - 1];
            if (text.Length > MaxLineChars) text = text[..MaxLineChars] + "...[cut]";
            if (sb.Length + text.Length + 16 > MaxOutputChars)
            {
                sb.Append("[output cut at 64 KB]\n");
                return new(sb.ToString());
            }
            sb.Append(i).Append(": ").Append(text).Append('\n');
        }
        if (to < lines.Length && (endLine is null || endLine > to)) sb.Append($"[more lines follow; at most {MaxLines} are shown at once]\n");
        return new(sb.ToString());
    }

    public async Task<ToolOutput> SearchAsync(string? pattern, string? pathGlob, CancellationToken ct)
    {
        if (PathRules.ValidatePattern(pattern) is { } badP) return new($"invalid pattern: {badP}", true);
        if (!string.IsNullOrEmpty(pathGlob) && PathRules.Validate(pathGlob) is { } badG) return new($"invalid path_glob: {badG}", true);

        List<string> args = ["grep", "-n", "-I", "-E", "--no-color", "--no-recurse-submodules", "-e", pattern!, sha, "--"];
        // The pathspec magic is added here, never by the model.
        if (!string.IsNullOrEmpty(pathGlob)) args.Add(":(glob)" + pathGlob);

        GitResult r;
        try { r = await Run([.. args], GrepTimeout, 1024 * 1024, ct); }
        catch (GitException) { return new("search timed out; use a narrower pattern or path_glob", true); }

        if (r.ExitCode == 1 && !r.Truncated) return new("no matches");
        if (r.ExitCode > 1) return new("search failed; the pattern may not be a valid extended regular expression", true);

        var sb = new StringBuilder();
        var count = 0;
        var prefix = sha + ":";
        foreach (var raw in r.StdoutText.Split('\n'))
        {
            if (raw.Length == 0) continue;
            var line = raw.StartsWith(prefix, StringComparison.Ordinal) ? raw[prefix.Length..] : raw;
            var m = MatchLine().Match(line);
            if (!m.Success) continue;
            if (count == MaxMatches) { sb.Append($"[more than {MaxMatches} matches; narrow the search]\n"); break; }
            var text = m.Groups[3].Value;
            if (text.Length > 300) text = text[..300] + "...";
            sb.Append(m.Groups[1].Value).Append(':').Append(m.Groups[2].Value).Append(": ").Append(text).Append('\n');
            count++;
        }
        return new(count == 0 ? "no matches" : sb.ToString());
    }

    public async Task<ToolOutput> ListDirAsync(string? path, CancellationToken ct)
    {
        var p = path is "." or "" or null ? "" : path.TrimEnd('/');
        if (p.Length > 0 && PathRules.Validate(p) is { } bad) return new($"invalid path: {bad}", true);

        var rev = p.Length == 0 ? sha : $"{sha}:{p}";
        var r = await Run(["ls-tree", "-z", rev], ReadTimeout, 1024 * 1024, ct);
        if (r.ExitCode != 0) return new("directory not found at the scanned commit", true);

        var sb = new StringBuilder();
        var n = 0;
        foreach (var rec in r.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            var tab = rec.IndexOf('\t');
            if (tab < 0) continue;
            var meta = rec[..tab].Split(' ');
            var name = rec[(tab + 1)..];
            if (n++ == 500) { sb.Append("[list cut at 500 entries]\n"); break; }
            sb.Append(meta[1] switch
            {
                "tree" => name + "/",
                "commit" => name + " (submodule)",
                _ => meta[0] == "120000" ? name + " (symlink)" : name,
            }).Append('\n');
        }
        return new(n == 0 ? "empty directory" : sb.ToString());
    }

    private async Task<(string Mode, string Type)?> LookupAsync(string path, CancellationToken ct)
    {
        var r = await Run(["ls-tree", "-z", sha, "--", path], ReadTimeout, 64 * 1024, ct);
        if (r.ExitCode != 0) return null;
        foreach (var rec in r.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            var tab = rec.IndexOf('\t');
            if (tab < 0 || rec[(tab + 1)..] != path) continue;
            var meta = rec[..tab].Split(' ');
            return (meta[0], meta[1]);
        }
        return null;
    }

    [GeneratedRegex(@"^(.*?):(\d+):(.*)$")]
    private static partial Regex MatchLine();
}
