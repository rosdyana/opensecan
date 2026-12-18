using PrScan.Data;
using PrScan.Options;
using PrScan.Pages.Scans;
using PrScan.Scanning;

namespace PrScan.Mcp;

/// <summary>What the MCP tools and the extension API both say about the latest scan of a pull request.</summary>
public sealed record PrFindings(ScanRow? Scan, List<FindingView> Open, int ReportOnlyCount)
{
    public const int MaxText = 4000;

    /// <summary>The latest scan of the PR with its open findings (worst first, then by file and line) and the count of report-only ones.</summary>
    public static async Task<PrFindings> LoadAsync(ScanStore scans, FindingStore findings, string repoId, int prId, CancellationToken ct)
    {
        var scan = await scans.LatestForPrAsync(repoId, prId, ct: ct);
        if (scan is null) return new PrFindings(null, [], 0);
        var all = (await findings.ListForScanAsync(scan.Id, ct)).Select(x => new FindingView(x.Finding, x.StateInScan)).ToList();
        var open = all.Where(v => v.IsOpen)
            .OrderByDescending(v => Severities.Rank(v.F.Severity)).ThenBy(v => v.F.File, StringComparer.Ordinal).ThenBy(v => v.F.Line).ThenBy(v => v.F.Id).ToList();
        return new PrFindings(scan, open, all.Count(v => v.IsReportOnly));
    }

    public static string ReportUrl(PrScanOptions o, long scanId) => o.PublicBaseUrl.TrimEnd('/') + "/scans/" + scanId;

    /// <summary>"succeeded" or "failed" once a scan has finished with a verdict, otherwise null.</summary>
    public static string? Result(ScanRow s) => s.Status is ScanStatus.Succeeded or ScanStatus.Failed ? s.Status : null;

    public static string? Cap(string? s, int max = MaxText) => s is null ? null : s.Length <= max ? s : s[..max] + " [truncated]";
}
