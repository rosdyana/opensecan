using PrScan.Data;

namespace PrScan.Scanning;

public static class Gate
{
    public static readonly string[] Thresholds = Severities.All;

    /// <summary>Fails when an open, not waived finding is at or above the threshold. Unanchored findings count too; problems that were already there (report-only) never do.</summary>
    public static bool Fails(IEnumerable<FindingRow> findings, string threshold)
    {
        var min = Severities.Rank(threshold);
        return findings.Any(f => f.State == FindingState.Open && !f.Waived && !f.Existing && Severities.Rank(f.Severity) >= min);
    }

    public static string Result(IEnumerable<FindingRow> findings, string threshold) =>
        Fails(findings, threshold) ? ScanStatus.Failed : ScanStatus.Succeeded;
}
