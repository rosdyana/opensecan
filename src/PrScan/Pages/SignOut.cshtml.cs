using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Pages;

/// <summary>Local sign-out only (any signed-in user, also one without a role). POST with an antiforgery token.</summary>
[Authorize]
public sealed class SignOutModel(AuditStore audit) : PageModel
{
    public IActionResult OnGet() => RedirectToPage("/Index");

    public async Task<IActionResult> OnPostAsync(CancellationToken ct)
    {
        await audit.AddAsync(User.AuditActor(), "signout", "", ct);
        await HttpContext.SignOutAsync(WebExtensions.CookieScheme);
        return RedirectToPage("/SignedOut");
    }
}
