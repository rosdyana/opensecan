using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages.Tokens;

/// <summary>Own personal access tokens: list, create (shown once), revoke. Any signed-in viewer.</summary>
[Authorize(Policy = Roles.ViewPolicy)]
public sealed class IndexModel(AccessTokenStore tokens, AuditStore audit, TimeProvider time) : PageModel
{
    public const int MaxDays = 90, DefaultDays = 30, MaxNameLength = 80;

    public List<AccessToken> Rows { get; private set; } = [];
    public DateTimeOffset Now => time.GetUtcNow();
    /// <summary>The full token, set only on the response to a create. It is never stored.</summary>
    public string? NewToken { get; private set; }
    public string? Error { get; private set; }

    public async Task OnGetAsync(CancellationToken ct) => Rows = await tokens.ListByOwnerAsync(User.OwnerId(), ct);

    public async Task<IActionResult> OnPostCreateAsync(string? name, int days, CancellationToken ct)
    {
        name = (name ?? "").Trim();
        if (name.Length is 0 or > MaxNameLength || name.Any(char.IsControl)) Error = $"Give the token a name of 1 to {MaxNameLength} characters.";
        else if (days is < 1 or > MaxDays) Error = $"Choose between 1 and {MaxDays} days.";
        if (Error is null)
        {
            var token = TokenSecrets.NewToken();
            var roles = User.Claims.Where(c => c.Type == Roles.RoleClaim && Roles.All.Contains(c.Value)).Select(c => c.Value).Distinct().ToArray();
            await tokens.CreateAsync(TokenSecrets.Hash(token), User.OwnerId(), User.Actor(), name, roles, TimeSpan.FromDays(days), ct);
            await audit.AddAsync(User.AuditActor(), "token-create", $"name: {name}, days: {days}, roles: {string.Join(",", roles)}", ct);
            NewToken = token;
            Response.Headers.CacheControl = "no-store";
        }
        Rows = await tokens.ListByOwnerAsync(User.OwnerId(), ct);
        return Page();
    }

    public async Task<IActionResult> OnPostRevokeAsync(long id, CancellationToken ct)
    {
        var t = await tokens.GetAsync(id, ct);
        if (t is null || t.OwnerOid != User.OwnerId() || !await tokens.RevokeAsync(id, User.OwnerId(), ct))
            return RedirectToPage("/Tokens/Index", new { msg = "token-missing" });
        await audit.AddAsync(User.AuditActor(), "token-revoke", $"id: {id}, name: {t.Name}", ct);
        return RedirectToPage("/Tokens/Index", new { msg = "token-revoked" });
    }
}
