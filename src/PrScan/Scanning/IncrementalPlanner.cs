using System.Security.Cryptography;
using System.Text;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

/// <summary>How a scan will review the PR: everything, or only files whose own PR diff changed since the last finished scan.</summary>
public sealed record ReviewPlan(string Kind, string Reason, IReadOnlyList<ChangedFile> ToReview, IReadOnlyList<ChangedFile> Carried)
{
    public const string Full = "full", Incremental = "incremental", BuiltInOnly = "built-in only";
}

public static class ScanFingerprint
{
    /// <summary>Changes whenever the prompts, the tool definitions or the skip rules change, so old results are never reused for new rules.</summary>
    public static string ConfigHash(ScanOptions scan, string? rulesFingerprint = null)
    {
        var sb = new StringBuilder();
        sb.Append(Prompts.System()).Append('\0').Append(Prompts.CheckSystem()).Append('\0').Append(Prompts.VerifySystem()).Append('\0');
        foreach (var t in ReviewTools.Definitions.Concat(ReviewTools.CheckDefinitions).Concat(ReviewTools.VerifyDefinitions)) sb.Append(t.Name).Append(t.InputSchemaJson).Append('\0');
        foreach (var g in scan.EffectiveSkipGlobs) sb.Append(g).Append('\0');
        if (rulesFingerprint is not null) sb.Append("rules:").Append(rulesFingerprint);
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }
}

public sealed class IncrementalPlanner(ScanStore scans, GitService git)
{
    public async Task<ReviewPlan> PlanAsync(ScanRow scan, ILlmProvider provider, string configHash, IReadOnlyList<ChangedFile> candidates, CancellationToken ct)
    {
        ReviewPlan Full(string why) => new(ReviewPlan.Full, why, candidates, []);

        if (scan.Trigger == "rescan") return Full("manual re-scan");
        var prev = await scans.PreviousFinishedAsync(scan.RepoId, scan.PrId, scan.Id, ct);
        if (prev is null) return Full("first review of this pull request");
        if (prev.Status == ScanStatus.Error) return Full("the earlier scan ended in an error");
        // A scan without the AI reviewed nothing: its file records must never be carried over.
        if (prev.ReviewKind == ReviewPlan.BuiltInOnly) return Full("the AI review was switched on since the last scan");
        if (prev.TargetRef != scan.TargetRef) return Full("the target branch changed");
        if (prev.Provider != provider.Name || prev.Model != provider.Model) return Full("the provider or model changed");
        if (prev.ConfigHash != configHash) return Full("the prompts or rules changed");
        if (!await git.CommitExistsAsync(scan.RepoId, prev.SourceCommit, ct)) return Full("the earlier commit is no longer available");

        var before = (await scans.FilesAsync(prev.Id, ct)).ToDictionary(f => f.Path, StringComparer.Ordinal);
        if (before.Count == 0) return Full("no record of the earlier review");

        // A file is unchanged when its own PR diff is: same blob on the base side and on the source side. A merge from
        // the target branch moves the base, so it shows up here as a change instead of being missed.
        List<ChangedFile> review = [], carried = [];
        foreach (var c in candidates)
        {
            if (before.TryGetValue(c.Path, out var b) && b.BaseBlob == c.BaseBlob && b.SourceBlob == c.SourceBlob && b.Outcome != FileOutcome.Skipped) carried.Add(c);
            else review.Add(c);
        }
        return new ReviewPlan(ReviewPlan.Incremental, $"{review.Count} of {candidates.Count} file(s) changed since the last review", review, carried);
    }
}
