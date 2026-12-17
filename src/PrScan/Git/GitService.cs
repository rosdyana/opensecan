using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Git;

public sealed record GitFetchRequest(
    string RepoId, string Project, string SourceRepoId, string SourceProject, int PrId,
    string SourceRef, string TargetRef, string ExpectedSourceCommit);

public sealed record FetchedPr(string SourceSha, string TargetSha, string MergeBase);

public sealed record GitDiff(string Text, bool Truncated);

public sealed record BlobRead(byte[] Bytes, bool Truncated, bool Ok);

/// <summary>One changed path of a PR, from the cheap file listing that runs before any content is diffed.</summary>
public sealed record ChangedFile(string Path, char Status, bool Binary, int Added, int Removed, string BaseBlob, string SourceBlob);

/// <summary>One bare repository per Azure DevOps repo. There is never a working tree.</summary>
public sealed class GitService(IGitRunner runner, IGitRemoteResolver resolver, IOptions<PrScanOptions> options, ILogger<GitService> log)
{
    private static readonly ConcurrentDictionary<string, SemaphoreSlim> Locks = new();
    private static readonly TimeSpan FetchTimeout = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan QuickTimeout = TimeSpan.FromSeconds(30);

    private PrScanOptions O => options.Value;

    public string RepoPath(string repoId)
    {
        if (!PathRules.IsSafeRepoId(repoId)) throw new GitException("invalid repository id");
        return Path.Combine(O.DataDirectory, "repos", repoId + ".git");
    }

    public ICodeReader OpenReader(string repoId, string sha) => new GitCodeReader(this, RepoPath(repoId), sha);

    public async Task CheckAsync(CancellationToken ct)
    {
        var r = await RunAsync(["--version"], null, QuickTimeout, 4096, null, ct);
        if (r.ExitCode != 0) throw new GitException("git is not usable");
    }

    public async Task<FetchedPr> FetchAsync(GitFetchRequest req, CancellationToken ct)
    {
        foreach (var r in new[] { req.SourceRef, req.TargetRef })
            if (!PathRules.IsSafeRef(r)) throw new GitException("the pull request uses a branch name that cannot be fetched safely");
        if (!PathRules.IsSha(req.ExpectedSourceCommit)) throw new GitException("the pull request has no source commit");

        var repo = RepoPath(req.RepoId);
        var target = Remote(req.Project, req.RepoId);
        var source = Remote(req.SourceProject, req.SourceRepoId);

        var gate = Locks.GetOrAdd(repo, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            if (!File.Exists(Path.Combine(repo, "HEAD")))
            {
                Directory.CreateDirectory(repo);
                Ok(await RunAsync(["init", "--bare", "--quiet", repo], null, QuickTimeout, 64 * 1024, null, ct), "init");
            }

            var srcLocal = $"refs/prscan/{req.PrId}/source";
            var tgtLocal = $"refs/prscan/{req.PrId}/target";
            await FetchRefAsync(repo, target, $"+{req.TargetRef}:{tgtLocal}", ct);
            await FetchRefAsync(repo, source, $"+{req.SourceRef}:{srcLocal}", ct);

            var srcSha = await RevParseAsync(repo, srcLocal, ct);
            var tgtSha = await RevParseAsync(repo, tgtLocal, ct);
            if (!string.Equals(srcSha, req.ExpectedSourceCommit, StringComparison.OrdinalIgnoreCase))
                throw new OutdatedCommitException();

            var mb = await RunAsync(["--git-dir", repo, "merge-base", tgtSha, srcSha], null, QuickTimeout, 4096, null, ct);
            var mbSha = mb.StdoutText.Trim();
            if (mb.ExitCode != 0 || !PathRules.IsSha(mbSha)) throw new GitException("source and target have no common history");
            return new FetchedPr(srcSha, tgtSha, mbSha);
        }
        finally { gate.Release(); }
    }

    /// <summary>
    /// Lists changed paths with status and line counts without producing any diff text, so a huge lock file costs nothing here.
    /// </summary>
    public async Task<List<ChangedFile>> ListChangesAsync(string repoId, string baseSha, string sourceSha, long maxBytes, CancellationToken ct)
    {
        if (!PathRules.IsSha(baseSha) || !PathRules.IsSha(sourceSha)) throw new GitException("invalid commit id");
        var repo = RepoPath(repoId);
        string[] common = ["--git-dir", repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "-z"];
        var names = await RunAsync([.. common, "--raw", "--no-abbrev", baseSha, sourceSha, "--"], null, QuickTimeout * 2, maxBytes, null, ct);
        var nums = await RunAsync([.. common, "--numstat", baseSha, sourceSha, "--"], null, QuickTimeout * 2, maxBytes, null, ct);
        if (names.Truncated || nums.Truncated) throw new GitException("PR too large");
        Ok(names, "diff"); Ok(nums, "diff");

        // raw -z: :mode mode baseBlob sourceBlob STATUS \0 path \0 ...    numstat -z: added \t removed \t path \0 ...
        var counts = new Dictionary<string, (int Added, int Removed, bool Binary)>(StringComparer.Ordinal);
        foreach (var rec in nums.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            var p = rec.Split('\t', 3);
            if (p.Length < 3) continue;
            var binary = p[0] == "-";
            counts[p[2]] = (binary ? 0 : int.Parse(p[0], System.Globalization.CultureInfo.InvariantCulture),
                binary ? 0 : int.Parse(p[1], System.Globalization.CultureInfo.InvariantCulture), binary);
        }
        List<ChangedFile> list = [];
        var t = names.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i + 1 < t.Length; i += 2)
        {
            var meta = t[i].TrimStart(':').Split(' ');
            if (meta.Length < 5) throw new GitException("git diff gave unexpected output");
            counts.TryGetValue(t[i + 1], out var c);
            list.Add(new ChangedFile(t[i + 1], meta[4][0], c.Binary, c.Added, c.Removed, meta[2], meta[3]));
        }
        return list;
    }

    /// <summary>Diffs only the given paths (literal pathspecs), in chunks that stay under the command-line limit. The cap is on the total.</summary>
    public async Task<GitDiff> DiffPathsAsync(string repoId, string baseSha, string sourceSha, IReadOnlyList<string> paths, long maxBytes, CancellationToken ct)
    {
        if (!PathRules.IsSha(baseSha) || !PathRules.IsSha(sourceSha)) throw new GitException("invalid commit id");
        var repo = RepoPath(repoId);
        var sb = new System.Text.StringBuilder();
        long left = maxBytes;
        var i = 0;
        while (i < paths.Count)
        {
            List<string> chunk = [];
            var chars = 0;
            while (i < paths.Count && chunk.Count < 200 && chars + paths[i].Length < 16_000)
            {
                if (PathRules.Validate(paths[i]) is not null) throw new GitException("a changed path cannot be diffed safely");
                chunk.Add(":(literal)" + paths[i]);
                chars += paths[i].Length + 10;
                i++;
            }
            if (chunk.Count == 0) throw new GitException("a changed path is too long");
            var r = await RunAsync(["--git-dir", repo, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "-U3",
                "--src-prefix=a/", "--dst-prefix=b/", baseSha, sourceSha, "--", .. chunk], null, QuickTimeout * 4, left, null, ct);
            if (r.Truncated) return new GitDiff(sb.ToString(), true);
            Ok(r, "diff");
            sb.Append(r.StdoutText);
            left -= r.Stdout.Length;
        }
        return new GitDiff(sb.ToString(), false);
    }

    /// <summary>
    /// Deletes refs/prscan/{pr}/* of PRs that are not in <paramref name="keepPrs"/>, then optionally runs gc. Both run under the repo
    /// lock so a fetch cannot start in the middle; plain reads take no lock and keep working.
    /// </summary>
    public async Task PruneAsync(string repoId, IReadOnlySet<int> keepPrs, bool runGc, CancellationToken ct)
    {
        var repo = RepoPath(repoId);
        if (!File.Exists(Path.Combine(repo, "HEAD"))) return;
        var gate = Locks.GetOrAdd(repo, _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct);
        try
        {
            var refs = await RunAsync(["--git-dir", repo, "for-each-ref", "--format=%(refname)", "refs/prscan/"], null, QuickTimeout, 4 * 1024 * 1024, null, ct);
            Ok(refs, "for-each-ref");
            foreach (var name in refs.StdoutText.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var parts = name.Trim().Split('/');
                if (parts.Length < 4 || !int.TryParse(parts[2], out var pr) || keepPrs.Contains(pr) || !PathRules.IsSafeRef(name.Trim())) continue;
                Ok(await RunAsync(["--git-dir", repo, "update-ref", "-d", name.Trim()], null, QuickTimeout, 4096, null, ct), "update-ref");
            }
            if (runGc) Ok(await RunAsync(["--git-dir", repo, "gc", "--prune=30.days.ago", "--quiet"], null, TimeSpan.FromMinutes(10), 1024 * 1024, null, ct), "gc");
        }
        finally { gate.Release(); }
    }

    public async Task<bool> CommitExistsAsync(string repoId, string sha, CancellationToken ct)
    {
        if (!PathRules.IsSha(sha)) return false;
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "cat-file", "-e", sha + "^{commit}"], null, QuickTimeout, 4096, null, ct);
        return r.ExitCode == 0;
    }

    /// <summary>
    /// Paths that differ between two commits, or null when the older commit is not in the repository (e.g. after a force push).
    /// </summary>
    public async Task<HashSet<string>?> ChangedPathsBetweenAsync(string repoId, string oldSha, string newSha, CancellationToken ct)
    {
        if (!PathRules.IsSha(oldSha) || !PathRules.IsSha(newSha) || !await CommitExistsAsync(repoId, oldSha, ct)) return null;
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "diff", "--name-only", "-z", "--no-ext-diff", "--no-textconv", "--no-renames", oldSha, newSha, "--"],
            null, QuickTimeout * 2, 8 * 1024 * 1024, null, ct);
        if (r.ExitCode != 0 || r.Truncated) return null;
        return r.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>Diff of one file between two commits, cut at <paramref name="maxChars"/>; null when it cannot be produced.</summary>
    public async Task<string?> FileDiffBetweenAsync(string repoId, string oldSha, string newSha, string path, int maxChars, CancellationToken ct)
    {
        if (!PathRules.IsSha(oldSha) || !PathRules.IsSha(newSha) || PathRules.Validate(path) is not null || !await CommitExistsAsync(repoId, oldSha, ct)) return null;
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "-U2",
            oldSha, newSha, "--", ":(literal)" + path], null, QuickTimeout, maxChars * 4L, null, ct);
        if (r.ExitCode != 0 && !r.Truncated) return null;
        var text = r.StdoutText;
        return text.Length > maxChars ? text[..maxChars] + "\n[diff cut]" : text;
    }

    /// <summary>Text of a file at a commit (cut at 1 MB), or null when it does not exist, is binary or cannot be read.</summary>
    public async Task<string?> ReadTextAsync(string repoId, string sha, string path, CancellationToken ct)
    {
        if (!PathRules.IsSha(sha) || PathRules.Validate(path) is not null) return null;
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "cat-file", "blob", $"{sha}:{path}"], null, QuickTimeout, 1024 * 1024, null, ct);
        if (r.ExitCode != 0 && !r.Truncated) return null;
        if (Array.IndexOf(r.Stdout, (byte)0, 0, Math.Min(r.Stdout.Length, 8000)) >= 0) return null;
        return r.StdoutText;
    }

    /// <summary>The blob of a file at a commit, at most <paramref name="maxBytes"/>. Ok is false when it cannot be read; Truncated when it is larger.</summary>
    public async Task<BlobRead> ReadBlobAsync(string repoId, string sha, string path, long maxBytes, CancellationToken ct)
    {
        if (!PathRules.IsSha(sha) || PathRules.Validate(path) is not null) return new BlobRead([], false, false);
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "cat-file", "blob", $"{sha}:{path}"], null, QuickTimeout * 2, maxBytes, null, ct);
        if (r.Truncated) return new BlobRead([], true, true);
        return new BlobRead(r.Stdout, false, r.ExitCode == 0);
    }

    /// <summary>
    /// The new-side line ranges a PR adds to one file (from hunk headers of a zero-context diff), or null when the diff cannot be produced
    /// or is too large. Only headers are used; no diff text is kept.
    /// </summary>
    public async Task<List<(int Start, int Count)>?> AddedRangesAsync(string repoId, string baseSha, string sourceSha, string path, long maxBytes, CancellationToken ct)
    {
        if (!PathRules.IsSha(baseSha) || !PathRules.IsSha(sourceSha) || PathRules.Validate(path) is not null) return null;
        var r = await RunAsync(["--git-dir", RepoPath(repoId), "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", "-U0",
            baseSha, sourceSha, "--", ":(literal)" + path], null, QuickTimeout * 4, maxBytes, null, ct);
        if (r.Truncated || r.ExitCode != 0) return null;
        List<(int, int)> ranges = [];
        foreach (var line in r.StdoutText.Split('\n'))
        {
            if (!line.StartsWith("@@", StringComparison.Ordinal)) continue;
            var plus = line.IndexOf(" +", StringComparison.Ordinal);
            if (plus < 0) continue;
            var end = line.IndexOf(' ', plus + 2);
            var spec = (end < 0 ? line[(plus + 2)..] : line[(plus + 2)..end]).Split(',');
            if (!int.TryParse(spec[0], out var start)) continue;
            var count = spec.Length > 1 && int.TryParse(spec[1], out var c) ? c : 1;
            if (count > 0) ranges.Add((start, count));
        }
        return ranges;
    }

    internal Task<GitResult> RunAsync(IReadOnlyList<string> args, GitRemote? remote, TimeSpan timeout, long cap, string? cwd, CancellationToken ct)
    {
        var env = GitEnvironment.Build(O.DataDirectory, O.Ado.CollectionUrl, O.Ado.Pat, remote);
        return runner.RunAsync(new GitCommand(args, env, timeout, cap, cwd ?? O.DataDirectory), ct);
    }

    private GitRemote Remote(string project, string repoId)
    {
        var r = resolver.Resolve(project, repoId);
        if (r.Url.StartsWith('-')) throw new GitException("invalid remote");
        // Production only ever talks https; file paths exist for the test seam alone.
        var isHttps = r.Url.StartsWith("https://", StringComparison.Ordinal);
        if (!isHttps && !r.AllowFileProtocol) throw new GitException("only https remotes are allowed");
        return r;
    }

    private async Task FetchRefAsync(string repo, GitRemote remote, string refspec, CancellationToken ct)
    {
        var r = await RunAsync(
            ["--git-dir", repo, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", remote.Url, refspec],
            remote, FetchTimeout, 1024 * 1024, null, ct);
        Ok(r, "fetch");
    }

    private async Task<string> RevParseAsync(string repo, string reference, CancellationToken ct)
    {
        var r = await RunAsync(["--git-dir", repo, "rev-parse", "--verify", "--quiet", reference + "^{commit}"], null, QuickTimeout, 4096, null, ct);
        var sha = r.StdoutText.Trim();
        if (r.ExitCode != 0 || !PathRules.IsSha(sha)) throw new GitException("fetched commit not found");
        return sha;
    }

    private void Ok(GitResult r, string what)
    {
        if (r.ExitCode == 0) return;
        // stderr goes to the log only, scrubbed; the stored error stays generic.
        log.LogWarning("git {What} failed with exit code {Code}: {Stderr}", what, r.ExitCode, Secrets.Scrub(Truncate(r.Stderr, 500), O.Ado.Pat));
        throw new GitException($"git {what} failed");
    }

    private static string Truncate(string s, int n) => s.Length <= n ? s : s[..n];
}

public static class Secrets
{
    public static string Scrub(string text, string secret)
    {
        if (string.IsNullOrEmpty(secret)) return text;
        var b64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(":" + secret));
        return text.Replace(secret, "***").Replace(b64, "***");
    }
}
