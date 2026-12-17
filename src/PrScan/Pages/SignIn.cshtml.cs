using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Options;

namespace PrScan.Pages;

/// <summary>The only place that starts the Microsoft sign-in. The return URL must be a local path.</summary>
[AllowAnonymous]
public sealed class SignInModel(IOptions<PrScanOptions> options, IHostEnvironment env) : PageModel
{
    public string ReturnUrl { get; private set; } = "/";
    public bool DevMode { get; private set; }

    public IActionResult OnGet(string? returnUrl)
    {
        ReturnUrl = ReturnUrls.Safe(returnUrl, Request.PathBase);
        if (options.Value.Entra.IsConfigured())
            return Challenge(new AuthenticationProperties { RedirectUri = ReturnUrl }, WebExtensions.OidcScheme);
        DevMode = env.IsDevelopment() && options.Value.DevSignIn;
        return Page();
    }
}
