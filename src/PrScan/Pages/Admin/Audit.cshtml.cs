using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Admin;

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class AuditModel(AuditStore audit, WebQueries queries) : PageModel
{
    public const int PageSize = 50;

    public List<AuditRow> Rows { get; private set; } = [];
    public int PageNo { get; private set; } = 1;
    public int LastPage { get; private set; } = 1;
    public long Total { get; private set; }

    public async Task OnGetAsync(int? p, CancellationToken ct)
    {
        Total = await queries.AuditCountAsync(ct);
        LastPage = Paging.LastPage(Total, PageSize);
        PageNo = Math.Min(Paging.Page(p), LastPage);
        Rows = await audit.ListAsync(PageSize, Paging.Offset(PageNo, PageSize), ct);
    }
}
