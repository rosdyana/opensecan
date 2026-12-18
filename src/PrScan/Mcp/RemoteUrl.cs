using System.Text.RegularExpressions;

namespace PrScan.Mcp;

/// <summary>
/// Reads the project and repository name out of a git remote URL of Azure DevOps Server or Services. Pure text parsing: the URL is
/// never fetched and its host is never contacted. Returns null for any form it does not know.
/// </summary>
public static class RemoteUrl
{
    public sealed record Parsed(string Project, string Repo);

    // user@host:v3/organization/Project/Repo (Azure DevOps ssh, scp-like).
    private static readonly Regex ScpV3 = new(@"^(?:[^@/\s:]+@)?[A-Za-z0-9.-]+:v3/(?<c>[^/\s]+)/(?<p>[^/\s]+)/(?<r>[^/\s]+)/?$",
        RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);

    public static Parsed? Parse(string? remote)
    {
        if (string.IsNullOrWhiteSpace(remote)) return null;
        remote = remote.Trim();
        if (remote.Length > 2048 || remote.Any(ch => ch <= ' ' || ch == 0x7f)) return null;

        if (!remote.Contains("://", StringComparison.Ordinal))
        {
            var m = ScpV3.Match(remote);
            return m.Success ? Make(Uri.UnescapeDataString(m.Groups["p"].Value), Uri.UnescapeDataString(m.Groups["r"].Value)) : null;
        }

        if (!Uri.TryCreate(remote, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http" or "ssh")) return null;
        var segs = u.AbsolutePath.Split('/', StringSplitOptions.RemoveEmptyEntries).Select(Uri.UnescapeDataString).ToArray();
        var i = Array.FindIndex(segs, s => s.Equals("_git", StringComparison.OrdinalIgnoreCase));
        if (i < 0 || i + 2 != segs.Length) return null;
        var repo = segs[i + 1];
        // https://host/DefaultCollection/_git/Repo and https://host/_git/Repo name the project after the repository.
        var project = i == 0 || segs[i - 1].Equals("DefaultCollection", StringComparison.OrdinalIgnoreCase) ? repo : segs[i - 1];
        return Make(project, repo);
    }

    private static Parsed? Make(string project, string repo) =>
        project.Length is 0 or > 256 || repo.Length is 0 or > 256 || project.Any(char.IsControl) || repo.Any(char.IsControl) ? null : new(project, repo);

    /// <summary>"feature/x" or "refs/heads/feature/x" as a full ref; null when it is not a safe ref name.</summary>
    public static string? NormalizeBranch(string? branch)
    {
        if (string.IsNullOrWhiteSpace(branch)) return null;
        branch = branch.Trim();
        var r = branch.StartsWith("refs/", StringComparison.Ordinal) ? branch : "refs/heads/" + branch;
        return Git.PathRules.IsSafeRef(r) ? r : null;
    }
}
