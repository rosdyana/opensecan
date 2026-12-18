using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Pages.Trends;

/// <summary>F40: the last 12 weeks of one repository.</summary>
[Authorize(Policy = Roles.ViewPolicy)]
public sealed class RepoModel(RepoStore repos, TrendStore trends, IOptions<PrScanOptions> options) : PageModel
{
    public RepoRow Repo { get; private set; } = null!;
    public List<TrendWeek> Weeks { get; private set; } = [];
    public TrendTotals Recent { get; private set; } = null!;
    public TrendTotals Previous { get; private set; } = null!;
    public bool AnyPrice { get; private set; }

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken ct)
    {
        var repo = await repos.GetAsync(id, ct);
        if (repo is null) return NotFound();
        Repo = repo;
        Weeks = await trends.WeeklyAsync(id, ct: ct);
        Recent = TrendTotals.Of(Weeks.Skip(8));
        Previous = TrendTotals.Of(Weeks.Skip(4).Take(4));
        AnyPrice = options.Value.Providers.Values.Any(p => p.InputPricePerMillion is not null || p.OutputPricePerMillion is not null);
        return Page();
    }
}
