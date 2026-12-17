using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Auth;

/// <summary>
/// Sign-in settings are required to start. Only Development with the explicit dev sign-in switch may go without them.
/// Messages name the setting and never include a value.
/// </summary>
public sealed class EntraOptionsValidator(IHostEnvironment env) : IValidateOptions<PrScanOptions>
{
    public ValidateOptionsResult Validate(string? name, PrScanOptions o)
    {
        if (env.IsDevelopment() && o.DevSignIn) return ValidateOptionsResult.Success;
        List<string> e = [];
        var x = o.Entra;
        if (!IsRealGuid(x.TenantId)) e.Add("PrScan:Entra:TenantId must be the tenant's directory id (a GUID, not a domain name)");
        if (!IsRealGuid(x.ClientId)) e.Add("PrScan:Entra:ClientId must be the app registration's application id (a GUID)");
        if (string.IsNullOrWhiteSpace(x.ClientSecret)) e.Add("PrScan:Entra:ClientSecret is required (set it in appsettings.Production.json or the environment, never in the repo)");
        return e.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(e);
    }

    private static bool IsRealGuid(string? s) => Guid.TryParse(s, out var g) && g != Guid.Empty;
}

public static class EntraOptionsExtensions
{
    public static bool IsConfigured(this EntraOptions x) =>
        Guid.TryParse(x.TenantId, out var t) && t != Guid.Empty && Guid.TryParse(x.ClientId, out var c) && c != Guid.Empty
        && !string.IsNullOrWhiteSpace(x.ClientSecret);

    public static string Authority(this EntraOptions x) => $"https://login.microsoftonline.com/{x.TenantId}/v2.0";
}
