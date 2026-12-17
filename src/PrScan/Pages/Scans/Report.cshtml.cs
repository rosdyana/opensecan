using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Pages.Scans;

/// <summary>A finding as one scan saw it. StateInScan is "open", "fixed" or "rejected" (by the second check).</summary>
public sealed record FindingView(FindingRow F, string StateInScan)
{
    public bool IsFixed => StateInScan == FindingState.Fixed;
    public bool IsRejected => StateInScan == FindingState.Rejected;
    public bool IsWaived => !IsFixed && !IsRejected && F.Waived;
    public bool IsOpen => !IsFixed && !IsRejected && !F.Waived;
}

/// <summary>
/// The filters of the report. To add one (for example the scanner that produced a finding): add a property here, a line in
/// <see cref="Matches"/>, a line in <see cref="From"/>, and a select in Report.cshtml.
/// </summary>
public sealed record ReportFilter(string? Severity, string? Category, string Show, string Q)
{
    public static readonly string[] Shows = ["all", "open", "waived", "fixed", "rejected"];

    public static ReportFilter From(string? severity, string? category, string? show, string? q, IEnumerable<FindingView> available) =>
        new(Severities.All.Contains(severity ?? "") ? severity : null,
            available.Select(a => a.F.Category).Contains(category ?? "") ? category : null,
            Shows.Contains(show ?? "") ? show! : "all",
            (q ?? "").Trim() is { Length: > 0 } t ? (t.Length > 100 ? t[..100] : t) : "");

    public bool Matches(FindingView v) =>
        (Severity is null || v.F.Severity == Severity)
        && (Category is null || v.F.Category == Category)
        && (Q.Length == 0 || v.F.File.Contains(Q, StringComparison.OrdinalIgnoreCase) || v.F.Title.Contains(Q, StringComparison.OrdinalIgnoreCase))
        && (Show == "all" || (Show == "open" && v.IsOpen) || (Show == "waived" && v.IsWaived) || (Show == "fixed" && v.IsFixed) || (Show == "rejected" && v.IsRejected));
}

[Authorize(Policy = Roles.ViewPolicy)]
public sealed class ReportModel(ScanStore scans, RepoStore repos, FindingStore findings, IOptions<PrScanOptions> options) : PageModel
{
    public const int MaxShown = 500;

    public ScanRow Scan { get; private set; } = null!;
    public RepoRow? Repo { get; private set; }
    public string? PrUrl { get; private set; }
    public ReportFilter Filter { get; private set; } = new(null, null, "all", "");
    public List<string> Categories { get; private set; } = [];
    public List<FindingView> Open { get; private set; } = [];
    public List<FindingView> Waived { get; private set; } = [];
    public List<FindingView> Fixed { get; private set; } = [];
    public List<FindingView> Rejected { get; private set; } = [];
    public int Hidden { get; private set; }
    public int TotalFindings { get; private set; }
    public List<SkippedFile> Skipped { get; private set; } = [];
    public string GateReason { get; private set; } = "";
    public bool IsLatest { get; private set; }
    public bool CanRescan => User.CanReview() && Repo is not null && Scan.Status is not (ScanStatus.Queued or ScanStatus.Running);

    public async Task<IActionResult> OnGetAsync(long id, string? severity, string? category, string? show, string? q, CancellationToken ct)
    {
        var scan = await scans.GetAsync(id, ct);
        if (scan is null) return NotFound();
        Scan = scan;
        Repo = await repos.GetAsync(scan.RepoId, ct);
        PrUrl = Fmt.PullRequestUrl(options.Value.Ado, Repo, scan.PrId);
        IsLatest = (await scans.LatestForPrAsync(scan.RepoId, scan.PrId, ct: ct))?.Id == scan.Id;

        var all = (await findings.ListForScanAsync(id, ct)).Select(x => new FindingView(x.Finding, x.StateInScan)).ToList();
        TotalFindings = all.Count;
        Categories = all.Select(a => a.F.Category).Distinct().Order().ToList();
        Filter = ReportFilter.From(severity, category, show, q, all);
        GateReason = Reason(scan, Repo, all);

        var shown = all.Where(Filter.Matches)
            .OrderByDescending(v => Severities.Rank(v.F.Severity)).ThenBy(v => v.F.File, StringComparer.Ordinal).ThenBy(v => v.F.Line).ThenBy(v => v.F.Id)
            .ToList();
        Hidden = Math.Max(0, shown.Count - MaxShown);
        shown = shown.Take(MaxShown).ToList();
        Open = shown.Where(v => v.IsOpen).ToList();
        Waived = shown.Where(v => v.IsWaived).ToList();
        Fixed = shown.Where(v => v.IsFixed).ToList();
        Rejected = shown.Where(v => v.IsRejected).ToList();
        Skipped = await scans.SkippedAsync(id, ct);
        return Page();
    }

    /// <summary>Why the scan has its status, in one sentence. Uses the repo's current gate level.</summary>
    public static string Reason(ScanRow scan, RepoRow? repo, IReadOnlyCollection<FindingView> all)
    {
        var gate = repo?.Gate ?? "high";
        var min = Severities.Rank(gate);
        var gating = all.Count(v => v.IsOpen && Severities.Rank(v.F.Severity) >= min);
        var waived = all.Count(v => v.IsWaived && Severities.Rank(v.F.Severity) >= min);
        return scan.Status switch
        {
            ScanStatus.Queued => "Waiting in the queue.",
            ScanStatus.Running => "The scan is running.",
            ScanStatus.Failed when scan.Trial => $"Failed (trial): {gating} open finding(s) at {gate} or above (gate level: {gate}). Trial mode was on, so the status posted to the PR was succeeded and the PR was not blocked.",
            ScanStatus.Failed => $"Failed: {gating} open finding(s) at {gate} or above (gate level: {gate}).",
            ScanStatus.Succeeded => $"Passed: no open finding at {gate} or above (gate level: {gate})." + (waived > 0 ? $" {waived} waived." : ""),
            ScanStatus.Error => "The scan did not finish, so the PR status is error. The PR is never passed on an error.",
            ScanStatus.Superseded => "Replaced by a scan of a newer commit.",
            ScanStatus.Outdated => "The PR changed while scanning, so nothing was posted.",
            _ => "",
        };
    }
}
