using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Dependencies;
using PrScan.Notifications;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Pages.Admin;

/// <summary>Runs the live checks when the page is opened: Azure DevOps, Git, queue, worker, AI providers and the vulnerability databases.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class HealthModel(HealthService health, OsvUpdateTrigger osv, AuditStore audit, IOptions<PrScanOptions> options, NotifyStore notifyStore) : PageModel
{
    public List<HealthItem> Items { get; private set; } = [];

    public List<NotifyStatusRow> Notifications { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct)
    {
        Items = await health.CheckAsync(ct);
        Notifications = await notifyStore.ListStatusAsync(ct);
    }

    /// <summary>Starts the update in the background. Without Enabled or a local folder the source would be the internet, so it is refused.</summary>
    public async Task<IActionResult> OnPostUpdateAsync(CancellationToken ct)
    {
        var o = options.Value.Osv;
        if (!o.Enabled && string.IsNullOrEmpty(o.LocalFolder)) return RedirectToPage("/Admin/Health", new { msg = "osv-off" });
        if (!osv.TryStart()) return RedirectToPage("/Admin/Health", new { msg = "osv-running" });
        await audit.AddAsync(User.AuditActor(), "osv-update", "started in the background", ct);
        return RedirectToPage("/Admin/Health", new { msg = "osv-started" });
    }
}
