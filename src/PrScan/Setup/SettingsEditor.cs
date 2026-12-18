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
    /// <summary>Set by the "Save anyway" checkbox, offered only after a network failure of the check.</summary>
    public bool SaveAnyway { get; set; }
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
    public string InputPrice { get; set => field = value ?? ""; } = "";
    public string OutputPrice { get; set => field = value ?? ""; } = "";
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
public sealed class SmtpForm
{
    public string Host { get; set => field = value ?? ""; } = "";
    public string Port { get; set => field = value ?? ""; } = "587";
    public string Security { get; set => field = value ?? ""; } = "StartTls";
    public bool AllowInsecureNone { get; set; }
    public string User { get; set => field = value ?? ""; } = "";
    public string Password { get; set => field = value ?? ""; } = "";
    public string From { get; set => field = value ?? ""; } = "";
    public string TestTo { get; set => field = value ?? ""; } = "";
    public bool HasPassword { get; set; }
}

public sealed partial class SettingsEditor(SettingsStore store, IOptions<PrScanOptions> options)
{
    [GeneratedRegex("^[A-Za-z0-9_-]{1,40}$")] private static partial Regex NameRx();

    // Keys of the form that the editor owns for one provider; any other stored key of that provider is carried over.
    private static readonly string[] ProviderKeys = ["Type", "BaseUrl", "Resource", "ApiKey", "Model", "InputPricePerMillion", "OutputPricePerMillion"];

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
                InputPrice = Price(p.Value.InputPricePerMillion), OutputPrice = Price(p.Value.OutputPricePerMillion),
            })],
        };
    }

    private static string Price(decimal? v) => v?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "";

    /// <summary>Blank means no price. A price is a number of 0 or more; a comma is read as the decimal separator.</summary>
    private static bool TryPrice(string text, out decimal? value)
    {
        value = null;
        var t = text.Trim().Replace(',', '.');
        if (t.Length == 0) return true;
        if (!decimal.TryParse(t, System.Globalization.NumberStyles.AllowDecimalPoint, System.Globalization.CultureInfo.InvariantCulture, out var d) || d < 0) return false;
        value = d;
        return true;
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

    // ---- stored secrets are reused only for the address they were entered for ----
    // A stored API key or PAT is never sent to a different host just because a field was left blank: an Admin who changes the
    // address has to type the secret again (otherwise "Test connection" or a save could be used to send it anywhere).

    private ProviderOptions EffectiveProvider(string name, Dictionary<string, string> stored)
    {
        var e = new ProviderOptions();
        if (options.Value.Providers.TryGetValue(name, out var o)) { e.Type = o.Type; e.BaseUrl = o.BaseUrl; e.Resource = o.Resource; e.ApiKey = o.ApiKey; }
        var k = $"PrScan:Providers:{name}:";
        if (stored.TryGetValue(k + "Type", out var t)) e.Type = t;
        if (stored.TryGetValue(k + "BaseUrl", out var b)) e.BaseUrl = b;
        if (stored.TryGetValue(k + "Resource", out var r)) e.Resource = r;
        if (stored.TryGetValue(k + "ApiKey", out var a)) e.ApiKey = a;
        return e;
    }

    private static string Norm(string? s) => (s ?? "").Trim().TrimEnd('/');

    private static bool SameTarget(ProviderOptions e, ProviderForm p) =>
        e.Type == p.Type && (p.Type == "Foundry"
            ? string.Equals(Norm(e.Resource), Norm(p.Resource), StringComparison.OrdinalIgnoreCase)
            : string.Equals(Norm(e.BaseUrl), Norm(p.BaseUrl), StringComparison.OrdinalIgnoreCase));

    /// <summary>The key a test connection may use for this row: the typed one, else the stored one only when the target is unchanged.</summary>
    public string KeyForProbe(ProviderForm p)
    {
        if (p.ApiKey.Length > 0) return p.ApiKey;
        var e = EffectiveProvider(p.Name.Trim(), store.Read());
        return !string.IsNullOrEmpty(e.ApiKey) && SameTarget(e, p) ? e.ApiKey : "";
    }

    private (string Url, string Pat) EffectiveAdo(Dictionary<string, string> stored) =>
        (stored.GetValueOrDefault("PrScan:Ado:CollectionUrl", options.Value.Ado.CollectionUrl), stored.GetValueOrDefault("PrScan:Ado:Pat", options.Value.Ado.Pat));

    public string PatForProbe(string collectionUrl, string typed)
    {
        if (typed.Length > 0) return typed;
        var e = EffectiveAdo(store.Read());
        return string.Equals(Norm(e.Url), Norm(collectionUrl), StringComparison.OrdinalIgnoreCase) ? e.Pat : "";
    }

    // ---- Entra ----

    private (string Tenant, string Client, string Secret) EffectiveEntra(Dictionary<string, string> stored) =>
    (
        stored.GetValueOrDefault("PrScan:Entra:TenantId", options.Value.Entra.TenantId),
        stored.GetValueOrDefault("PrScan:Entra:ClientId", options.Value.Entra.ClientId),
        stored.GetValueOrDefault("PrScan:Entra:ClientSecret", options.Value.Entra.ClientSecret)
    );

    private static bool SameId(string a, string b) => string.Equals((a ?? "").Trim(), (b ?? "").Trim(), StringComparison.OrdinalIgnoreCase);

    /// <summary>The secret a test or check may use: the typed one, else the stored one only when tenant and client ID are unchanged.</summary>
    public string EntraSecretForProbe(EntraForm f)
    {
        if (f.ClientSecret.Trim().Length > 0) return f.ClientSecret.Trim();
        var e = EffectiveEntra(store.Read());
        return e.Secret.Length > 0 && SameId(e.Tenant, f.TenantId) && SameId(e.Client, f.ClientId) ? e.Secret : "";
    }

    public Task<ProbeResult> TestEntraAsync(EntraForm f, ISetupProbes probes, CancellationToken ct) =>
        probes.TestEntraAsync(f.TenantId.Trim(), f.ClientId.Trim(), EntraSecretForProbe(f), ct);

    /// <summary>
    /// Checks the values against Microsoft, then saves. A failed check saves nothing; only a network failure can be overridden
    /// (<see cref="EntraForm.SaveAnyway"/>), never an answer that rejected the values.
    /// </summary>
    public async Task<(SaveResult Result, ProbeResult? Probe)> SaveEntraCheckedAsync(EntraForm f, string actor, ISetupProbes probes, CancellationToken ct)
    {
        var secret = EntraSecretForProbe(f);
        if (secret.Length == 0)
        {
            // Nothing typed and nothing that may be reused: a stored secret is not carried over to another tenant or client ID.
            if (EffectiveEntra(store.Read()).Secret.Length > 0)
                return (new SaveResult(false, ["PrScan:Entra:ClientSecret: type the secret again. The stored one is only used with the tenant and client ID it was entered for."], []), null);
            return (await SaveEntraAsync(f, actor, ct), null); // the store names what is missing
        }
        var probe = await probes.TestEntraAsync(f.TenantId.Trim(), f.ClientId.Trim(), secret, ct);
        if (!probe.Ok && !(probe.Unreachable && f.SaveAnyway))
            return (new SaveResult(false, [probe.Message], []), probe);
        return (await SaveEntraAsync(f, actor, ct), probe);
    }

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
                    // Foundry shows only the names field; the first name is the model (the hidden single-model box is not used).
                    var model = p.ModelNames.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? p.Model.Trim();
                    d[k + "Model"] = model;
                }
                else
                {
                    var url = p.BaseUrl.Trim();
                    if (!url.TrimEnd('/').EndsWith("/v1", StringComparison.OrdinalIgnoreCase)) errors.Add($"Provider '{name}': the base URL must end with /v1.");
                    d[k + "BaseUrl"] = url;
                    d[k + "Model"] = p.Model.Trim();
                }
                foreach (var (key, text) in new[] { ("InputPricePerMillion", p.InputPrice), ("OutputPricePerMillion", p.OutputPrice) })
                {
                    if (!TryPrice(text, out var price)) errors.Add($"Provider '{name}': {key} must be a number of 0 or more, or empty.");
                    else if (price is not null) d[k + key] = price.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                var eff = EffectiveProvider(name, old);
                var loopback = p.Type == "OpenAI" && Uri.TryCreate(p.BaseUrl.Trim(), UriKind.Absolute, out var bu) && bu.IsLoopback; // a local server may have no key
                if (p.ApiKey.Length > 0) d[k + "ApiKey"] = p.ApiKey.Trim();
                else if (!string.IsNullOrEmpty(eff.ApiKey) && SameTarget(eff, p))
                {
                    if (old.TryGetValue(k + "ApiKey", out var key)) d[k + "ApiKey"] = key; // blank keeps the stored key (it stays where it is when it comes from appsettings)
                }
                else if (!loopback) errors.Add($"Provider '{name}': type the API key. Keys are never shown again, so it cannot be kept after the address changed or after a test connection.");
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
        var eff = EffectiveAdo(d);
        d["PrScan:Ado:CollectionUrl"] = f.CollectionUrl.Trim();
        d["PrScan:Ado:HookUser"] = f.HookUser.Trim().Length > 0 ? f.HookUser.Trim() : "prscan-hook";
        if (f.Pat.Length > 0) d["PrScan:Ado:Pat"] = f.Pat.Trim();
        else if (eff.Pat.Length > 0 && !string.Equals(Norm(eff.Url), Norm(f.CollectionUrl), StringComparison.OrdinalIgnoreCase))
            return (new SaveResult(false, ["PrScan:Ado:Pat: type the token again. The stored one is only used for the address it was entered for."], []), null);
        string? generated = null;
        if (f.HookPassword.Length > 0) d["PrScan:Ado:HookPassword"] = f.HookPassword;
        else if (f.Regenerate || (!d.ContainsKey("PrScan:Ado:HookPassword") && options.Value.Ado.HookPassword.Length == 0))
            d["PrScan:Ado:HookPassword"] = generated = NewHookPassword();
        var r = await store.SaveAsync(d, actor, ct);
        return (r, r.Saved ? generated : null);
    }

    public SmtpForm SmtpFromOptions()
    {
        var m = options.Value.Smtp;
        return new SmtpForm { Host = m.Host, Port = m.Port.ToString(), Security = m.Security, AllowInsecureNone = m.AllowInsecureNone, User = m.User, From = m.From, HasPassword = m.Password.Length > 0 };
    }

    private (string Host, string User, string Password) EffectiveSmtp(Dictionary<string, string> stored) =>
    (
        stored.GetValueOrDefault("PrScan:Smtp:Host", options.Value.Smtp.Host),
        stored.GetValueOrDefault("PrScan:Smtp:User", options.Value.Smtp.User),
        stored.GetValueOrDefault("PrScan:Smtp:Password", options.Value.Smtp.Password)
    );

    /// <summary>The typed password, else the stored one, but only for the host and user it was entered for (it must not travel to another server).</summary>
    public string SmtpPasswordForProbe(SmtpForm f)
    {
        if (f.Password.Length > 0) return f.Password;
        var e = EffectiveSmtp(store.Read());
        return e.Password.Length > 0 && SameId(e.Host, f.Host) && SameId(e.User, f.User) ? e.Password : "";
    }

    /// <summary>The options the form describes, for the test mail. Null with an error message when the form is not usable.</summary>
    public (SmtpOptions? Options, string? Error) SmtpForTest(SmtpForm f)
    {
        if (!int.TryParse(f.Port.Trim(), out var port)) return (null, "The port must be a number.");
        var o = new SmtpOptions { Host = f.Host.Trim(), Port = port, Security = f.Security, AllowInsecureNone = f.AllowInsecureNone, User = f.User.Trim(), Password = SmtpPasswordForProbe(f), From = f.From.Trim() };
        if (o.User.Length > 0 && o.Password.Length == 0) return (null, "Type the password again: the stored one is only used with the host and user it was entered for.");
        var errors = store.Validate(new Dictionary<string, string>(store.Read(), StringComparer.OrdinalIgnoreCase)
        {
            ["PrScan:Smtp:Host"] = o.Host, ["PrScan:Smtp:Port"] = port.ToString(), ["PrScan:Smtp:Security"] = o.Security,
            ["PrScan:Smtp:AllowInsecureNone"] = o.AllowInsecureNone ? "true" : "false", ["PrScan:Smtp:User"] = o.User, ["PrScan:Smtp:Password"] = o.Password, ["PrScan:Smtp:From"] = o.From,
        }).Where(x => x.Contains("Smtp", StringComparison.Ordinal)).ToList();
        return errors.Count > 0 ? (null, string.Join(" ", errors)) : (o, null);
    }

    public Task<SaveResult> SaveSmtpAsync(SmtpForm f, string actor, CancellationToken ct)
    {
        var d = store.Read();
        foreach (var k in d.Keys.Where(k => k.StartsWith("PrScan:Smtp:", StringComparison.OrdinalIgnoreCase)).ToList()) d.Remove(k);
        var host = f.Host.Trim();
        if (host.Length == 0 && f.From.Trim().Length == 0)
            return store.SaveAsync(d, actor, ct); // email is switched off
        if (!int.TryParse(f.Port.Trim(), out var port)) return Task.FromResult(new SaveResult(false, ["PrScan:Smtp:Port: the port must be a number."], []));
        var eff = EffectiveSmtp(store.Read());
        var password = f.Password;
        if (password.Length == 0 && f.User.Trim().Length > 0)
        {
            if (eff.Password.Length > 0 && SameId(eff.Host, host) && SameId(eff.User, f.User)) password = eff.Password; // blank keeps the stored password
            else return Task.FromResult(new SaveResult(false, ["PrScan:Smtp:Password: type the password again. The stored one is only used with the host and user it was entered for."], []));
        }
        d["PrScan:Smtp:Host"] = host;
        d["PrScan:Smtp:Port"] = port.ToString();
        d["PrScan:Smtp:Security"] = f.Security;
        d["PrScan:Smtp:AllowInsecureNone"] = f.AllowInsecureNone ? "true" : "false";
        d["PrScan:Smtp:User"] = f.User.Trim();
        d["PrScan:Smtp:From"] = f.From.Trim();
        if (f.User.Trim().Length > 0) d["PrScan:Smtp:Password"] = password;
        return store.SaveAsync(d, actor, ct);
    }
}
