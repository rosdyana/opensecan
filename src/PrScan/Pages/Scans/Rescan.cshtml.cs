using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Ado;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Scanning;

namespace PrScan.Pages.Scans;

/// <summary>Re-scan of the PR's current commit. Reviewer and Admin only; PrIntake writes the audit entry.</summary>
[Authorize(Policy = Roles.ReviewPolicy)]
public sealed class RescanModel(ScanStore scans, PrIntake intake) : PageModel
{
    public IActionResult OnGet(long id) => RedirectToPage("/Scans/Report", new { id });

    public async Task<IActionResult> OnPostAsync(long id, CancellationToken ct)
    {
        var scan = await scans.GetAsync(id, ct);
        if (scan is null) return NotFound();
        try
        {
            var made = await intake.RescanAsync(scan.RepoId, scan.PrId, User.Actor(), ct);
            return made is null
                ? RedirectToPage("/Scans/Report", new { id, msg = "rescan-refused" })
                : RedirectToPage("/Scans/Report", new { id = made.Id, msg = "rescan-queued" });
        }
        catch (Exception e) when (e is AdoException or HttpRequestException)
        {
            return RedirectToPage("/Scans/Report", new { id, msg = "rescan-ado" });
        }
    }
}
