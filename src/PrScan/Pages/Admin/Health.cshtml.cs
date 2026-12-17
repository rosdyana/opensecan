using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Scanning;

namespace PrScan.Pages.Admin;

/// <summary>Runs the live checks when the page is opened: Azure DevOps, Git, queue, worker and AI providers.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class HealthModel(HealthService health) : PageModel
{
    public List<HealthItem> Items { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Items = await health.CheckAsync(ct);
}
