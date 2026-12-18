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
public sealed class SignInModel(IOptions<PrScanOptions> options, IHostEnvironment env, PrScan.Setup.SetupProof proof,
    IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions> oidc, PrScan.Data.AuditStore audit, ILogger<SignInModel> log) : PageModel
{
    public string ReturnUrl { get; private set; } = "/";
    public bool DevMode { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? returnUrl, CancellationToken ct)
    {
        ReturnUrl = ReturnUrls.Safe(returnUrl, Request.PathBase);
        if (options.Value.Entra.IsConfigured())
        {
            // Load the Microsoft configuration document here: inside Challenge a failure would be an unhandled 500. A wrong tenant ID or a
            // server that cannot reach Microsoft ends up on a page that explains it (the exception text is never shown).
            try
            {
                var o = oidc.Get(WebExtensions.OidcScheme);
                if (o.ConfigurationManager is { } cm) await cm.GetConfigurationAsync(ct);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.LogWarning("sign-in: the Microsoft configuration could not be loaded ({Type}); check the Entra settings and that this server can reach Microsoft", ex.GetType().Name);
                await audit.AddAsync("anonymous", "signin-failed", "entra-config", ct);
                return Redirect(Request.PathBase + "/auth-error?reason=config");
            }
            var props = new AuthenticationProperties { RedirectUri = ReturnUrl };
            // The setup cookie is SameSite=Strict, so the browser does not send it on the return from Microsoft. This request is
            // same-site: check the cookie here and carry the result through the (protected) sign-in state.
            if (proof.IsValid(Request)) props.Items[WebExtensions.SetupProofItem] = "1";
            return Challenge(props, WebExtensions.OidcScheme);
        }
        DevMode = env.IsDevelopment() && options.Value.DevSignIn;
        return Page();
    }
}
