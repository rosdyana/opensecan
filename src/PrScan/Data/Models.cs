namespace PrScan.Data;

public static class ScanStatus
{
    public const string Queued = "queued", Running = "running", Succeeded = "succeeded", Failed = "failed",
        Error = "error", Superseded = "superseded", Outdated = "outdated";
}

public static class FindingSource
{
    public const string Ai = "ai";
}

public static class FindingState
{
    public const string Open = "open", Fixed = "fixed", Rejected = "rejected";
}

public sealed record RepoRow(string Id, string Project, string Name, bool Enabled, string? Provider, string Gate, bool ScanDrafts, bool BuiltInOnly = false, string DisabledScanners = "", bool QualityGate = false, bool Trial = false)
{
    /// <summary>Ids of built-in scanners that are switched off for this repository (comma separated in the database).</summary>
    public IReadOnlySet<string> DisabledScannerSet => DisabledScanners.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToHashSet(StringComparer.Ordinal);
}

public sealed record ScanRow(
    long Id, string RepoId, int PrId, string SourceCommit, string TargetRef, string Title, string Status, int Attempt, string Trigger,
    string? Provider, string? Model, DateTime QueuedAt, DateTime? StartedAt, DateTime? FinishedAt, string? Summary,
    string? Error, string? GateResult, long InputTokens, long OutputTokens, int ToolCalls, bool Published,
    long? IterationId, string? RequestedBy, string? MergeBase, string? ConfigHash, string? ReviewKind, string? ReviewNote, string? Checks = null, string? Warnings = null, bool Trial = false)
{
    /// <summary>Warnings the scanners raised (for example a missing vulnerability database), one per line; they are kept so a re-publish and the report show them.</summary>
    public IReadOnlyList<string> WarningList => Lines.Where(l => !l.StartsWith('@')).ToList();

    private IEnumerable<string> Lines => (Warnings ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>How the repository rules file was used by this scan, for the report: "applied (...)", "none" or "invalid: ..."; null for scans from before the file existed.</summary>
    public string? RulesFileStatus => Lines.FirstOrDefault(l => l.StartsWith("@rules:", StringComparison.Ordinal))?["@rules:".Length..];

    /// <summary>Plain information lines (not warnings) for the summary and the report.</summary>
    public IReadOnlyList<string> InfoList => Lines.Where(l => l.StartsWith("@info:", StringComparison.Ordinal)).Select(l => l["@info:".Length..]).ToList();
}

public sealed record FindingRow(
    long Id, string RepoId, int PrId, string Fingerprint, string Severity, string Category, string File, int Line,
    string LineText, string Title, string Body, string? Suggestion, bool Anchored, string State, long FirstScanId,
    long LastScanId, long? ThreadId, long? CommentId, string? ThreadStatus, bool Waived, string? WaivedBy,
    bool Reactivated, string? RenderedHash, string LastSeenCommit, string? FixedCommit = null, string? ReopenCommit = null, string? Reason = null, string? ReopenKind = null, string? LastReplyKey = null,
    string Source = FindingSource.Ai, string RuleId = "", bool Existing = false)
{
    public bool IsBuiltIn => Source != FindingSource.Ai;
}

public sealed record SkippedFile(string Path, string Reason);

/// <summary>One file of a scan's PR diff. Outcome is reviewed, carried (not reviewed again) or skipped.</summary>
public sealed record ScanFile(string Path, string BaseBlob, string SourceBlob, string Outcome);

public static class FileOutcome
{
    public const string Reviewed = "reviewed", Carried = "carried", Skipped = "skipped";
}

public sealed record AuditRow(long Id, DateTime At, string Actor, string Action, string Detail);

public sealed record PrState(string RepoId, int PrId, long? SummaryThreadId, long? SummaryCommentId, string? LastStatus, string? LastStatusCommit);

public static class ScanRowExtensions
{
    /// <summary>A scan belongs to the PR as it is now only if both the source commit and the target branch are unchanged.</summary>
    public static bool Matches(this ScanRow scan, PrScan.Ado.AdoPullRequest pr) =>
        scan.SourceCommit == pr.SourceCommit && scan.TargetRef == pr.TargetRefName;
}
