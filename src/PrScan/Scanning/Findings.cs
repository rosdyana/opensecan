namespace PrScan.Scanning;

public static class Severities
{
    public static readonly string[] All = ["critical", "high", "medium", "low"];
    public static readonly string[] Categories = ["bug", "security", "performance", "maintainability", "quality"];

    /// <summary>Higher is worse; unknown values rank below low.</summary>
    public static int Rank(string severity) => severity switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
}

/// <summary>A place in the scanned commit, as named by the model.</summary>
public sealed record CodeRef(string File, int Line);

/// <summary>A finding exactly as the model submitted it, after validation. DuplicateOf is the existing helper a quality finding claims is duplicated.</summary>
public sealed record RawFinding(string Severity, string Category, string File, int Line, string Title, string Explanation, string? Suggestion, long? KnownId = null, CodeRef? DuplicateOf = null);

/// <summary>The checker's answer for one earlier finding: fixed, present or unsure, with a short reason.</summary>
public sealed record CheckVerdict(string Verdict, string Reason);

public static class Verdicts
{
    public const string Fixed = "fixed", Present = "present", Unsure = "unsure";
    public static readonly string[] All = [Fixed, Present, Unsure];
}

/// <summary>What the prompt tells the model about earlier findings of the same PR.</summary>
/// <summary>What the checker is shown for one earlier finding.</summary>
public sealed record CheckItem(long Id, string File, int Line, string Severity, string Title, string Body, string LineText, string Hint, string OldCode, string Change);

/// <summary>A finding of the built-in checks, as the AI is told about it: where and what, never an id.</summary>
public sealed record BuiltInNote(string File, int Line, string Severity, string Title);

public sealed record EarlierFinding(long Id, string File, int Line, string Severity, string Title, bool Waived);

public sealed record ReviewResult(
    IReadOnlyList<SummaryEntry> Changes, IReadOnlyList<SummaryEntry> Risks, IReadOnlyList<RawFinding> Findings,
    IReadOnlyList<Skipped> Skipped);

/// <summary>The second check's answer for one new finding. Evidence is only meaningful for a rejection.</summary>
public sealed record VerifyVerdict(string Verdict, string Reason, string? EvidenceFile, int? EvidenceLine);

public static class VerifyVerdicts
{
    public const string Confirmed = "confirmed", Rejected = "rejected";
    public static readonly string[] All = [Confirmed, Rejected];
}

/// <summary>What the second check is shown for one new critical or high finding.</summary>
public sealed record VerifyItem(int Id, string File, int Line, string Severity, string Category, string Title, string Body, string Hunk);
