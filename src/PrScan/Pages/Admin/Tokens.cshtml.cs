using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Admin;

/// <summary>Every personal access token with its owner; an admin can revoke any of them.</summary>
[Authorize(Policy = Roles.AdminPolicy)]
public sealed class TokensModel(AccessTokenStore tokens, AuditStore audit, TimeProvider time) : PageModel
{
    public List<AccessToken> Rows { get; private set; } = [];
    public DateTimeOffset Now => time.GetUtcNow();

    public async Task OnGetAsync(CancellationToken ct) => Rows = await tokens.ListAllAsync(ct);

    public async Task<IActionResult> OnPostRevokeAsync(long id, CancellationToken ct)
    {
        var t = await tokens.GetAsync(id, ct);
        if (t is null || !await tokens.RevokeAsync(id, null, ct)) return RedirectToPage("/Admin/Tokens", new { msg = "token-missing" });
        await audit.AddAsync(User.AuditActor(), "token-revoke", $"id: {id}, name: {t.Name}, owner: {t.OwnerName} ({t.OwnerOid})", ct);
        return RedirectToPage("/Admin/Tokens", new { msg = "token-revoked" });
    }
}
