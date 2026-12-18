using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Trends;

/// <summary>F40: the last 4 weeks of every enabled repository.</summary>
[Authorize(Policy = Roles.ViewPolicy)]
public sealed class IndexModel(RepoStore repos, TrendStore trends) : PageModel
{
    public List<RepoTrendSummary> Rows { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) =>
        Rows = await trends.OverviewAsync(await repos.ListAsync(enabledOnly: true, ct: ct), ct: ct);
}
