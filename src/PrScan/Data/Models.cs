namespace PrScan.Data;

public static class ScanStatus
{
    public const string Queued = "queued", Running = "running", Succeeded = "succeeded", Failed = "failed",
        Error = "error", Superseded = "superseded", Outdated = "outdated";
}

public static class FindingState
{
    public const string Open = "open", Fixed = "fixed";
}

public sealed record RepoRow(string Id, string Project, string Name, bool Enabled, string? Provider, string Gate, bool ScanDrafts);

public sealed record ScanRow(
    long Id, string RepoId, int PrId, string SourceCommit, string TargetRef, string Title, string Status, int Attempt, string Trigger,
    string? Provider, string? Model, DateTime QueuedAt, DateTime? StartedAt, DateTime? FinishedAt, string? Summary,
    string? Error, string? GateResult, long InputTokens, long OutputTokens, int ToolCalls, bool Published,
    long? IterationId, string? RequestedBy);

public sealed record FindingRow(
    long Id, string RepoId, int PrId, string Fingerprint, string Severity, string Category, string File, int Line,
    string LineText, string Title, string Body, string? Suggestion, bool Anchored, string State, long FirstScanId,
    long LastScanId, long? ThreadId, long? CommentId, string? ThreadStatus, bool Waived, string? WaivedBy,
    bool Reactivated, string? RenderedHash, string LastSeenCommit);

public sealed record SkippedFile(string Path, string Reason);

public sealed record AuditRow(long Id, DateTime At, string Actor, string Action, string Detail);

public sealed record PrState(string RepoId, int PrId, long? SummaryThreadId, long? SummaryCommentId, string? LastStatus, string? LastStatusCommit);

public static class ScanRowExtensions
{
    /// <summary>A scan belongs to the PR as it is now only if both the source commit and the target branch are unchanged.</summary>
    public static bool Matches(this ScanRow scan, PrScan.Ado.AdoPullRequest pr) =>
        scan.SourceCommit == pr.SourceCommit && scan.TargetRef == pr.TargetRefName;
}
