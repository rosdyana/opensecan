namespace PrScan.Quality;

/// <summary>Whether a result is about code quality or about leftovers typical of careless or pasted generated code.</summary>
public enum QualityKind { Quality, Slop }

/// <summary>Built-in quality results are never above medium.</summary>
public enum QualitySeverity { Low, Medium }

/// <summary>Languages the analyzer understands. JavaScript covers JSX, TypeScript covers TSX.</summary>
public enum QualityLanguage { JavaScript, TypeScript, CSharp, Python }

/// <summary>
/// One finding. <see cref="Message"/> and <see cref="Fix"/> are short and single-line. They are built from fixed
/// text plus, at most, identifiers copied from the analyzed file (cut to 60 safe characters). Even so, text that
/// came from the file is untrusted: the publisher must neutralize it (Markdown, mentions, links) like model text.
/// </summary>
public sealed record QualityResult(
    string RuleId, string Title, QualitySeverity Severity, QualityKind Kind, int Line, string Message, string Fix);

/// <summary>Result of analyzing one file. <see cref="NotAnalyzed"/> holds a short reason when the file was skipped.</summary>
public sealed record QualityOutcome(IReadOnlyList<QualityResult> Results, string? NotAnalyzed)
{
    public bool Analyzed => NotAnalyzed is null;
    public static QualityOutcome Skipped(string reason) => new([], reason);
}

/// <summary>Size and time caps. Over a cap the file is reported as not analyzed.</summary>
public sealed record QualityLimits
{
    public int MaxChars { get; init; } = 8_000_000;
    public TimeSpan MaxTime { get; init; } = TimeSpan.FromSeconds(10);
    public int MaxResultsPerRule { get; init; } = 10;
    public int MaxNesting { get; init; } = 400;
}

/// <summary>Catalog entry for a rule: used for documentation, tests and the report.</summary>
public sealed record QualityRule(
    string Id, string Title, QualitySeverity Severity, QualityKind Kind, QualityLanguage[] Languages, string Fix);
