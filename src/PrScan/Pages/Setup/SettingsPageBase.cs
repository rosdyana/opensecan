using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using PrScan.Auth;
using PrScan.Options;
using PrScan.Setup;

namespace PrScan.Pages.Setup;

/// <summary>
/// The Entra, AI provider and Azure DevOps forms, shared by the wizard steps (/setup/ai, /setup/ado) and /admin/settings.
/// Secrets are write-only: the forms never carry a stored secret, and a blank field keeps it. Every save restarts the app.
/// </summary>
[Microsoft.AspNetCore.Authorization.Authorize(Policy = Roles.AdminPolicy)]
public abstract class SettingsPageBase(SettingsEditor editor, ISetupProbes probes) : PageModel
{
    [BindProperty] public EntraForm Entra { get; set; } = new();
    [BindProperty] public AiForm Ai { get; set; } = new();
    [BindProperty] public AdoForm Ado { get; set; } = new();

    protected SettingsEditor Editor => editor;
    public List<string> Errors { get; } = [];
    public bool Restarting { get; private set; }
    public string? GeneratedHookPassword { get; private set; }
    public Dictionary<int, ProbeResult> ProviderProbes { get; } = [];
    public ProbeResult? AdoProbe { get; private set; }
    public ProbeResult? EntraProbe { get; private set; }
    /// <summary>The save was blocked because Microsoft could not be reached: the form offers "Save anyway".</summary>
    public bool EntraOfferSaveAnyway { get; private set; }
    public bool HasEntraSecret => editor.HasEntraSecret;

    /// <summary>Where the wizard continues after a save (empty on /admin/settings).</summary>
    public virtual string? NextPage => null;
    public virtual string? NextLabel => null;

    private string Actor => User.AuditActor();

    public void OnGet() => Load(entra: true, ai: true, ado: true);

    private void Load(bool entra, bool ai, bool ado)
    {
        if (entra) Entra = editor.EntraFromOptions();
        if (ai) Ai = editor.AiFromOptions();
        if (ado) Ado = editor.AdoFromOptions();
    }

    // A form that is posted back keeps what was typed (secrets excepted, they are never rendered), the others show the current state.
    private void KeepOthers(bool entra, bool ai, bool ado) => Load(entra, ai, ado);

    public async Task<IActionResult> OnPostEntraAsync(CancellationToken ct)
    {
        KeepOthers(false, true, true);
        var (r, probe) = await editor.SaveEntraCheckedAsync(Entra, Actor, probes, ct);
        EntraOfferSaveAnyway = !r.Ok && probe is { Unreachable: true };
        Done(r);
        return Page();
    }

    public async Task<IActionResult> OnPostTestEntraAsync(CancellationToken ct)
    {
        KeepOthers(false, true, true);
        EntraProbe = await editor.TestEntraAsync(Entra, probes, ct);
        EntraOfferSaveAnyway = EntraProbe.Unreachable;
        return Page();
    }

    public async Task<IActionResult> OnPostAiAsync(CancellationToken ct)
    {
        KeepOthers(true, false, true);
        Done(await editor.SaveAiAsync(Ai, Actor, ct));
        return Page();
    }

    public async Task<IActionResult> OnPostTestProviderAsync(int index, CancellationToken ct)
    {
        KeepOthers(true, false, true);
        if (index < 0 || index >= Ai.Providers.Count) return Page();
        var p = Ai.Providers[index];
        var o = new ProviderOptions
        {
            Type = p.Type, BaseUrl = p.BaseUrl.Trim().Length > 0 ? p.BaseUrl.Trim() : null, Resource = p.Resource.Trim().Length > 0 ? p.Resource.Trim() : null,
            ApiKey = editor.KeyForProbe(p),
            Model = p.Type == "Foundry" && p.ModelNames.Trim().Length > 0 ? p.ModelNames.Trim() : p.Model.Trim(),
        };
        var r = await probes.TestProviderAsync(o, ct);
        ProviderProbes[index] = r;
        if (r.Ok && r.Models.Count > 0 && !r.Models.Contains(p.Model)) p.Model = r.Models[0];
        return Page();
    }

    public async Task<IActionResult> OnPostAdoAsync(CancellationToken ct)
    {
        KeepOthers(true, true, false);
        var (r, generated) = await editor.SaveAdoAsync(Ado, Actor, ct);
        Done(r);
        // Shown in this response only (a redirect would need somewhere to keep it, and the app restarts right after the save).
        GeneratedHookPassword = generated;
        if (Restarting) Ado = editor.AdoFromOptions();
        return Page();
    }

    public async Task<IActionResult> OnPostTestAdoAsync(CancellationToken ct)
    {
        KeepOthers(true, true, false);
        AdoProbe = await probes.TestAdoAsync(Ado.CollectionUrl.Trim(), editor.PatForProbe(Ado.CollectionUrl, Ado.Pat), ct);
        return Page();
    }

    private void Done(SaveResult r)
    {
        Errors.AddRange(r.Errors);
        Restarting = r.Saved;
        if (r.Ok && !r.Saved) Errors.Add("Nothing changed.");
    }

    public static bool Selected(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
