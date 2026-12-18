using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Ado;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Scanning;

namespace PrScan.Pages.Scans;

/// <summary>F39: remembers an open finding as a false positive for its repository and waives it now.</summary>
[Authorize(Policy = Roles.ReviewPolicy)]
public sealed class FalsePositiveModel(ScanStore scans, RepoStore repos, FindingStore findings, FalsePositiveStore falsePositives,
    IAdoClient ado, GateRefresher refresher, AuditStore audit, ILogger<FalsePositiveModel> log) : PageModel
{
    public IActionResult OnGet(long id) => RedirectToPage("/Scans/Report", new { id });

    public async Task<IActionResult> OnPostAsync(long id, long findingId, string? reason, CancellationToken ct)
    {
        var scan = await scans.GetAsync(id, ct);
        if (scan is null) return NotFound();
        var view = (await findings.ListForScanAsync(id, ct)).Select(x => new FindingView(x.Finding, x.StateInScan)).FirstOrDefault(v => v.F.Id == findingId);
        if (view is null) return NotFound();
        var f = view.F;
        if (ReportModel.AdminOnly(f) && !User.IsAdmin()) return StatusCode(StatusCodes.Status403Forbidden);
        reason = (reason ?? "").Trim();
        if (reason.Length is 0 or > FalsePositiveKey.MaxReason) return RedirectToPage("/Scans/Report", new { id, msg = "fp-reason" });
        var repo = await repos.GetAsync(scan.RepoId, ct);
        if (repo is null || !view.IsOpen || f is not { State: FindingState.Open, Waived: false }) return RedirectToPage("/Scans/Report", new { id, msg = "fp-gone" });

        var actor = User.AuditActor();
        try
        {
            // Azure DevOps first: when it fails nothing is stored, because an active thread would undo the waiver at the next sync.
            if (f.ThreadId is { } tid)
            {
                await ado.SetThreadStatusAsync(f.RepoId, f.PrId, (int)tid, "byDesign", ct);
                await ado.AddCommentAsync(f.RepoId, f.PrId, (int)tid,
                    $"Marked as a false positive by {MarkdownSanitizer.Neutralize(User.Actor())}: {MarkdownSanitizer.Neutralize(reason)}\n\nSimilar findings in this repository will not be raised again.\n\n<sub>PR scan</sub>", ct);
            }
        }
        catch (Exception e) when (e is AdoException or HttpRequestException)
        {
            return RedirectToPage("/Scans/Report", new { id, msg = "fp-ado" });
        }

        await falsePositives.AddAsync(f, reason, actor, ct);
        await findings.UpdateThreadStateAsync(f with { Waived = true, WaivedBy = $"{FalsePositiveKey.WaivedByPrefix}: {actor}", ThreadStatus = f.ThreadId is null ? f.ThreadStatus : "byDesign" }, ct);
        await audit.AddAsync(actor, "false-positive-add", $"{f.RepoId}#{f.PrId}, finding: {f.Id}, rule: {(f.IsBuiltIn ? f.RuleId : f.Category)}, file: {f.File}", ct);

        // The same path a human waiver takes: re-read the threads and repost the status when the gate result changed.
        try
        {
            var pr = await ado.GetPullRequestAsync(f.RepoId, f.PrId, ct);
            if (pr is { Status: "active" }) await refresher.RefreshAsync(repo, pr, ct);
        }
        catch (Exception e) when (e is AdoException or HttpRequestException)
        {
            log.LogWarning("gate refresh after a false positive failed: {Type}", e.GetType().Name);
        }
        return RedirectToPage("/Scans/Report", new { id, msg = "fp-added" });
    }
}
