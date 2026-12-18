using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;
using PrScan.Setup;

namespace PrScan.Pages.Setup;

/// <summary>
/// Setup steps 1 and 2: the setup code, then the Microsoft Entra values. Open to anonymous visitors, so every step checks itself:
/// the code (constant time, rate limited), the signed claim cookie, and that no Admin exists yet.
/// </summary>
[AllowAnonymous]
public sealed class IndexModel(SetupCode code, SetupAttempts attempts, SetupProof proof, SetupState state, UserStore users, AuditStore audit,
    SettingsEditor editor, ISetupProbes probes, IOptions<PrScanOptions> options, ILogger<IndexModel> log) : PageModel
{
    public bool HasProof { get; private set; }
    public string? Error { get; private set; }
    public bool Restarting { get; private set; }
    public string RedirectUri => RedirectUriFor(options.Value.PublicBaseUrl);
    public bool SignInConfigured => !state.SetupMode;
    public bool HasSecret => editor.HasEntraSecret;
    public ProbeResult? Probe { get; private set; }
    public bool OfferSaveAnyway { get; private set; }
    [BindProperty] public EntraForm Entra { get; set; } = new();

    /// <summary>PublicBaseUrl (with its path, if IIS hosts PrScan under one) plus /signin-oidc.</summary>
    public static string RedirectUriFor(string publicBaseUrl) => publicBaseUrl.TrimEnd('/') + "/signin-oidc";

    /// <summary>
    /// Setup is over once sign-in works and an enabled Admin exists. In setup mode it is never over, even with Admins in the table
    /// (Entra values removed, or the settings file deleted): the code holder must be able to get back in, and "/" sends everyone here.
    /// </summary>
    private async Task<bool> SetupOverAsync(CancellationToken ct) => !state.SetupMode && await users.HasEnabledAdminAsync(ct);

    public async Task<IActionResult> OnGetAsync(CancellationToken ct)
    {
        if (await SetupOverAsync(ct)) return RedirectToPage("/Index"); // setup is over; Admins use /admin/settings
        HasProof = proof.IsValid(Request);
        Entra = editor.EntraFromOptions();
        return Page();
    }

    public async Task<IActionResult> OnPostCodeAsync(string? code_, CancellationToken ct)
    {
        if (await SetupOverAsync(ct)) return RedirectToPage("/Index");
        var ip = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (!attempts.TryTake(ip))
        {
            log.LogWarning("setup code: too many attempts from {Remote}", ip);
            return StatusCode(StatusCodes.Status429TooManyRequests);
        }
        if (!code.Matches(code_))
        {
            // The attempted value is never logged or stored.
            log.LogWarning("setup code: wrong code from {Remote}", ip);
            await audit.AddAsync("anonymous", "setup-code-failed", "remote: " + ip, ct);
            Error = "That code is not right. It is in setup-code.txt in the PrScan data directory on the server.";
            Entra = editor.EntraFromOptions();
            return Page();
        }
        proof.Grant(Response);
        return RedirectToPage("/Setup/Index");
    }

    public async Task<IActionResult> OnPostEntraAsync(CancellationToken ct)
    {
        // Only with the claim cookie, and only until the first Admin exists (this also lets the code holder fix a typo before anyone signed in).
        if (await SetupOverAsync(ct) || !proof.IsValid(Request)) return StatusCode(StatusCodes.Status403Forbidden);
        HasProof = true;
        var (r, probe) = await editor.SaveEntraCheckedAsync(Entra, "setup", probes, ct);
        if (!r.Ok)
        {
            Error = string.Join(" ", r.Errors);
            OfferSaveAnyway = probe is { Unreachable: true };
            return Page();
        }
        Restarting = true; // r.Saved is false when nothing changed: the values are already active, the link still works
        return Page();
    }

    public async Task<IActionResult> OnPostTestEntraAsync(CancellationToken ct)
    {
        if (await SetupOverAsync(ct) || !proof.IsValid(Request)) return StatusCode(StatusCodes.Status403Forbidden);
        HasProof = true;
        Probe = await editor.TestEntraAsync(Entra, probes, ct);
        OfferSaveAnyway = Probe.Unreachable;
        return Page();
    }
}
