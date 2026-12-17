namespace PrScan.Scanning;

public static class Severities
{
    public static readonly string[] All = ["critical", "high", "medium", "low"];
    public static readonly string[] Categories = ["bug", "security", "performance", "maintainability"];

    /// <summary>Higher is worse; unknown values rank below low.</summary>
    public static int Rank(string severity) => severity switch { "critical" => 4, "high" => 3, "medium" => 2, "low" => 1, _ => 0 };
}

/// <summary>A finding exactly as the model submitted it, after validation.</summary>
public sealed record RawFinding(string Severity, string Category, string File, int Line, string Title, string Explanation, string? Suggestion);

/// <summary>The model's verdict on an earlier open finding.</summary>
public sealed record PreviousClaim(long Id, string State);

/// <summary>What the prompt tells the model about earlier findings of the same PR.</summary>
public sealed record EarlierFinding(long Id, string File, int Line, string Severity, string Title, bool Waived);

public sealed record ReviewResult(
    string Summary, IReadOnlyList<RawFinding> Findings, IReadOnlyList<PreviousClaim> Claims,
    IReadOnlyList<Skipped> Skipped, long InputTokens, long OutputTokens, int ToolCalls);
