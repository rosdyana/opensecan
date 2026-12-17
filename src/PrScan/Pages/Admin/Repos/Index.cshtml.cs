using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Ado;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Admin.Repos;

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class IndexModel(RepoStore repos, IAdoClient ado, AuditStore audit) : PageModel
{
    public List<RepoRow> Repos { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken ct) => Repos = await repos.ListAsync(ct: ct);

    /// <summary>Pulls the repository list from Azure DevOps. New repositories start disabled.</summary>
    public async Task<IActionResult> OnPostRefreshAsync(CancellationToken ct)
    {
        try
        {
            var before = (await repos.ListAsync(ct: ct)).Select(r => r.Id).ToHashSet();
            var found = await ado.ListRepositoriesAsync(ct);
            var added = 0;
            foreach (var r in found)
            {
                if (r.Project?.Name is not { Length: > 0 } project || !PrScan.Git.PathRules.IsSafeRepoId(r.Id)) continue;
                await repos.UpsertDiscoveredAsync(r.Id, project, r.Name, ct);
                if (!before.Contains(r.Id)) added++;
            }
            await audit.AddAsync(User.AuditActor(), "repos-refresh", $"{found.Count} found, {added} new", ct);
            return RedirectToPage("/Admin/Repos/Index", new { msg = "refreshed" });
        }
        catch (Exception e) when (e is AdoException or HttpRequestException)
        {
            return RedirectToPage("/Admin/Repos/Index", new { msg = "refresh-failed" });
        }
    }
}
