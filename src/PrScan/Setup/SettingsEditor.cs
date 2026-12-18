using System.Security.Cryptography;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Setup;

public sealed class EntraForm
{
    public string TenantId { get; set => field = value ?? ""; } = "";
    public string ClientId { get; set => field = value ?? ""; } = "";
    /// <summary>Write-only: never filled from the stored value. Blank keeps what is stored.</summary>
    public string ClientSecret { get; set => field = value ?? ""; } = "";
}

public sealed class ProviderForm
{
    public string Name { get; set => field = value ?? ""; } = "";
    /// <summary>"Foundry" or "OpenAI".</summary>
    public string Type { get; set => field = value ?? ""; } = "OpenAI";
    public string Resource { get; set => field = value ?? ""; } = "";
    public string BaseUrl { get; set => field = value ?? ""; } = "";
    public string ApiKey { get; set => field = value ?? ""; } = "";
    public string Model { get; set => field = value ?? ""; } = "";
    /// <summary>Foundry: model or deployment names, comma separated (what the test connection tries).</summary>
    public string ModelNames { get; set => field = value ?? ""; } = "";
    public bool Remove { get; set; }
    public bool HasKey { get; set; }
}

public sealed class AiForm
{
    public List<ProviderForm> Providers { get; set; } = [];
    public string DefaultProvider { get; set => field = value ?? ""; } = "";
    public bool NoAi { get; set; }
}

public sealed class AdoForm
{
    public string CollectionUrl { get; set => field = value ?? ""; } = "";
    public string Pat { get; set => field = value ?? ""; } = "";
    public string HookUser { get; set => field = value ?? ""; } = "prscan-hook";
    public string HookPassword { get; set => field = value ?? ""; } = "";
    public bool Regenerate { get; set; }
    public bool HasPat { get; set; }
    public bool HasHookPassword { get; set; }
}

/// <summary>Turns wizard forms into the full settings dictionary. Secrets are write-only: blank keeps the stored value.</summary>
public sealed partial class SettingsEditor(SettingsStore store, IOptions<PrScanOptions> options)
{
    [GeneratedRegex("^[A-Za-z0-9_-]{1,40}$")] private static partial Regex NameRx();

    // Keys of the form that the editor owns for one provider; any other stored key of that provider is carried over.
    private static readonly string[] ProviderKeys = ["Type", "BaseUrl", "Resource", "ApiKey", "Model"];

    public EntraForm EntraFromOptions()
    {
        var x = options.Value.Entra;
        return new EntraForm { TenantId = x.TenantId, ClientId = x.ClientId };
    }

    public bool HasEntraSecret => options.Value.Entra.ClientSecret.Length > 0;

    public AiForm AiFromOptions()
    {
        var o = options.Value;
        return new AiForm
        {
            NoAi = o.Providers.Count == 0,
            DefaultProvider = o.DefaultProvider,
            Providers = [.. o.Providers.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).Select(p => new ProviderForm
            {
                Name = p.Key, Type = p.Value.Type, Resource = p.Value.Resource ?? "", BaseUrl = p.Value.BaseUrl ?? "",
                Model = p.Value.Model, ModelNames = p.Value.Model, HasKey = !string.IsNullOrEmpty(p.Value.ApiKey),
            })],
        };
    }

    public AdoForm AdoFromOptions()
    {
        var a = options.Value.Ado;
        return new AdoForm
        {
            CollectionUrl = a.CollectionUrl, HookUser = a.HookUser.Length > 0 ? a.HookUser : "prscan-hook",
            HasPat = a.Pat.Length > 0, HasHookPassword = a.HookPassword.Length > 0,
        };
    }

    /// <summary>The stored API key (or the configured one) of a provider, for a test connection with a blank key field.</summary>
    public string? KnownApiKey(string name) => options.Value.Providers.TryGetValue(name, out var p) ? p.ApiKey : null;
    public string KnownPat => options.Value.Ado.Pat;

    // ---- Entra ----

    public Task<SaveResult> SaveEntraAsync(EntraForm f, string actor, CancellationToken ct)
    {
        var d = store.Read();
        d["PrScan:Entra:TenantId"] = f.TenantId.Trim();
        d["PrScan:Entra:ClientId"] = f.ClientId.Trim();
        if (f.ClientSecret.Length > 0) d["PrScan:Entra:ClientSecret"] = f.ClientSecret.Trim();
        return store.SaveAsync(d, actor, ct);
    }

    // ---- AI providers ----

    public Task<SaveResult> SaveAiAsync(AiForm f, string actor, CancellationToken ct)
    {
        var old = store.Read();
        var d = old.Where(kv => !kv.Key.StartsWith("PrScan:Providers:", StringComparison.OrdinalIgnoreCase)
            && !kv.Key.Equals("PrScan:DefaultProvider", StringComparison.OrdinalIgnoreCase)).ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);
        List<string> errors = [];
        List<string> names = [];
        if (!f.NoAi)
            foreach (var p in f.Providers.Where(p => !p.Remove && p.Name.Trim().Length > 0))
            {
                var name = p.Name.Trim();
                if (!NameRx().IsMatch(name)) { errors.Add("Provider names may use letters, digits, - and _ (up to 40)."); continue; }
                if (names.Contains(name, StringComparer.OrdinalIgnoreCase)) { errors.Add($"Provider name '{name}' is used twice."); continue; }
                names.Add(name);
                var k = $"PrScan:Providers:{name}:";
                // Carry over keys of this provider that the form does not manage (effort, limits, ...).
                foreach (var kv in old.Where(kv => kv.Key.StartsWith(k, StringComparison.OrdinalIgnoreCase) && !ProviderKeys.Contains(kv.Key[k.Length..], StringComparer.OrdinalIgnoreCase)))
                    d[kv.Key] = kv.Value;
                d[k + "Type"] = p.Type;
                if (p.Type == "Foundry")
                {
                    d[k + "Resource"] = p.Resource.Trim();
                    var model = p.Model.Trim().Length > 0 ? p.Model.Trim() : p.ModelNames.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                    d[k + "Model"] = model;
                }
                else
                {
                    var url = p.BaseUrl.Trim();
                    if (!url.TrimEnd('/').EndsWith("/v1", StringComparison.OrdinalIgnoreCase)) errors.Add($"Provider '{name}': the base URL must end with /v1.");
                    d[k + "BaseUrl"] = url;
                    d[k + "Model"] = p.Model.Trim();
                }
                if (p.ApiKey.Length > 0) d[k + "ApiKey"] = p.ApiKey.Trim();
                else if (old.TryGetValue(k + "ApiKey", out var key)) d[k + "ApiKey"] = key; // blank keeps the stored key
            }
        if (errors.Count > 0) return Task.FromResult(new SaveResult(false, errors, []));
        if (names.Count > 0)
            d["PrScan:DefaultProvider"] = names.FirstOrDefault(n => n.Equals(f.DefaultProvider, StringComparison.OrdinalIgnoreCase)) ?? names[0];
        return store.SaveAsync(d, actor, ct);
    }

    // ---- Azure DevOps ----

    public static string NewHookPassword() => new(RandomNumberGenerator.GetItems<char>("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", 32));

    /// <summary>A generated hook password is returned once, for the response of this save (it is stored, never shown again).</summary>
    public async Task<(SaveResult Result, string? GeneratedPassword)> SaveAdoAsync(AdoForm f, string actor, CancellationToken ct)
    {
        var d = store.Read();
        d["PrScan:Ado:CollectionUrl"] = f.CollectionUrl.Trim();
        d["PrScan:Ado:HookUser"] = f.HookUser.Trim().Length > 0 ? f.HookUser.Trim() : "prscan-hook";
        if (f.Pat.Length > 0) d["PrScan:Ado:Pat"] = f.Pat.Trim();
        string? generated = null;
        if (f.HookPassword.Length > 0) d["PrScan:Ado:HookPassword"] = f.HookPassword;
        else if (f.Regenerate || (!d.ContainsKey("PrScan:Ado:HookPassword") && options.Value.Ado.HookPassword.Length == 0))
            d["PrScan:Ado:HookPassword"] = generated = NewHookPassword();
        var r = await store.SaveAsync(d, actor, ct);
        return (r, r.Saved ? generated : null);
    }
}
