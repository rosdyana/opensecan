namespace PrScan.Scanning;

public static class Severities
{
    public static readonly string[] All = ["critical", "high", "medium", "low"];
    public static readonly string[] Categories = ["bug", "security", "performance", "maintainability"];

    /// <summary>Higher is worse; unknown values rank below low.</summary>
    public static int Rank(string severity) => severity switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
}

/// <summary>A finding exactly as the model submitted it, after validation.</summary>
public sealed record RawFinding(string Severity, string Category, string File, int Line, string Title, string Explanation, string? Suggestion, long? KnownId = null);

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
    string Summary, IReadOnlyList<RawFinding> Findings,
    IReadOnlyList<Skipped> Skipped);
