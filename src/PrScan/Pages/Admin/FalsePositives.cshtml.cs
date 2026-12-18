using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Admin;

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class FalsePositivesModel(FalsePositiveStore store, RepoStore repos, AuditStore audit) : PageModel
{
    public const int PageSize = 50;

    public List<FalsePositiveRow> Rows { get; private set; } = [];
    public List<RepoRow> Repos { get; private set; } = [];
    public string? RepoId { get; private set; }
    public int PageNo { get; private set; } = 1;
    public int LastPage { get; private set; } = 1;
    public long Total { get; private set; }

    public string RepoName(string id) => Repos.FirstOrDefault(r => r.Id == id) is { } r ? Fmt.RepoName(r, id) : id;

    public async Task OnGetAsync(string? repo, int? p, CancellationToken ct)
    {
        Repos = await repos.ListAsync(ct: ct);
        RepoId = Repos.Any(r => r.Id == repo) || !string.IsNullOrEmpty(repo) ? repo : null;
        Total = await store.CountAsync(RepoId, ct);
        LastPage = Paging.LastPage(Total, PageSize);
        PageNo = Math.Min(Paging.Page(p), LastPage);
        Rows = await store.ListAsync(RepoId, PageSize, Paging.Offset(PageNo, PageSize), ct);
    }

    public async Task<IActionResult> OnPostRemoveAsync(long id, string? repo, CancellationToken ct)
    {
        var row = await store.GetAsync(id, ct);
        if (row is null || !await store.RemoveAsync(id, ct)) return RedirectToPage("/Admin/FalsePositives", new { repo, msg = "fp-missing" });
        await audit.AddAsync(User.AuditActor(), "false-positive-remove",
            $"repo: {row.RepoId}, id: {row.Id}, rule: {(row.RuleId.Length > 0 ? row.RuleId : row.Category)}, file: {row.File}", ct);
        return RedirectToPage("/Admin/FalsePositives", new { repo, msg = "fp-removed" });
    }
}
