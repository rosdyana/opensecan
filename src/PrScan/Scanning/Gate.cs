using PrScan.Data;

namespace PrScan.Scanning;

public static class Gate
{
    public static readonly string[] Thresholds = Severities.All;

    /// <summary>The category of code quality and slop findings, from any source (built-in rules or the AI).</summary>
    public const string QualityCategory = "quality";

    /// <summary>
    /// The one rule for what can fail a PR: open, not waived, not a problem that was already there (report-only), at or above the
    /// threshold and, for the quality category, only when the repository opted in (F75). Unanchored findings count too.
    /// </summary>
    public static bool Counts(FindingRow f, string threshold, bool qualityGate) =>
        f.State == FindingState.Open && !f.Waived && !f.Existing && Severities.Rank(f.Severity) >= Severities.Rank(threshold)
        && (qualityGate || f.Category != QualityCategory);

    public static bool Fails(IEnumerable<FindingRow> findings, string threshold, bool qualityGate) =>
        findings.Any(f => Counts(f, threshold, qualityGate));

    public static string Result(IEnumerable<FindingRow> findings, string threshold, bool qualityGate) =>
        Fails(findings, threshold, qualityGate) ? ScanStatus.Failed : ScanStatus.Succeeded;
}
