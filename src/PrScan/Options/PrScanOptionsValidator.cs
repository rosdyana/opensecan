using Microsoft.Extensions.Options;

namespace PrScan.Options;

/// <summary>Messages name the setting and never include a secret value.</summary>
public sealed class PrScanOptionsValidator : IValidateOptions<PrScanOptions>
{
    public static readonly string[] Efforts = ["low", "medium", "high", "xhigh", "max"];

    public ValidateOptionsResult Validate(string? name, PrScanOptions o)
    {
        List<string> e = [];
        void Need(bool ok, string msg) { if (!ok) e.Add(msg); }
        static bool Abs(string? s, out Uri u) => Uri.TryCreate(s, UriKind.Absolute, out u!);

        Need(Abs(o.PublicBaseUrl, out var pub) && pub.Scheme == Uri.UriSchemeHttps, "PrScan:PublicBaseUrl must be an absolute https URL");
        Need(!string.IsNullOrWhiteSpace(o.DataDirectory) && Path.IsPathRooted(o.DataDirectory), "PrScan:DataDirectory must be an absolute path");

        // Azure DevOps and the AI providers are entered in the setup wizard after sign-in works, so an entirely empty section is
        // valid (the scan worker stays idle until it is filled). Anything entered must still be right.
        var a = o.Ado;
        var adoEmpty = a.CollectionUrl.Length == 0 && a.Pat.Length == 0 && a.HookUser.Length == 0 && a.HookPassword.Length == 0;
        if (!adoEmpty)
        {
            Need(Abs(a.CollectionUrl, out var col) && col.Scheme == Uri.UriSchemeHttps && col.UserInfo.Length == 0,
                "PrScan:Ado:CollectionUrl must be an absolute https URL without credentials");
            Need(!string.IsNullOrWhiteSpace(a.Pat), "PrScan:Ado:Pat is required");
            Need(!string.IsNullOrWhiteSpace(a.ApiVersion), "PrScan:Ado:ApiVersion is required");
            Need(!string.IsNullOrWhiteSpace(a.HookUser), "PrScan:Ado:HookUser is required");
            Need(a.HookPassword.Length >= 16, "PrScan:Ado:HookPassword must be at least 16 characters");
        }
        Need(a.PollSeconds >= 0, "PrScan:Ado:PollSeconds must be 0 or more");

        var s = o.Scan;
        Need(s.MaxParallel is >= 1 and <= 16, "PrScan:Scan:MaxParallel must be 1..16");
        Need(s.TimeoutMinutes >= 1, "PrScan:Scan:TimeoutMinutes must be at least 1");
        Need(s.MaxDiffTokens >= 1000, "PrScan:Scan:MaxDiffTokens must be at least 1000");
        Need(s.MaxToolCalls >= 1, "PrScan:Scan:MaxToolCalls must be at least 1");
        Need(s.MaxTotalTokens >= 1000, "PrScan:Scan:MaxTotalTokens must be at least 1000");
        Need(s.RetentionDays >= 1, "PrScan:Scan:RetentionDays must be at least 1");
        Need(s.MaxQualityComments is >= 0 and <= 200, "PrScan:Scan:MaxQualityComments must be 0..200");
        Need(s.ScannerTimeoutSeconds >= 1, "PrScan:Scan:ScannerTimeoutSeconds must be at least 1");
        Need(s.MaxScanFileBytes >= 1024, "PrScan:Scan:MaxScanFileBytes must be at least 1024");
        Need(s.MaxScanLineChars >= 200, "PrScan:Scan:MaxScanLineChars must be at least 200");
        Need(s.SizeMaxFileLines >= 50, "PrScan:Scan:SizeMaxFileLines must be at least 50");
        Need(s.SizeMaxFunctionLines >= 10, "PrScan:Scan:SizeMaxFunctionLines must be at least 10");
        Need(s.SizeMaxNesting >= 2, "PrScan:Scan:SizeMaxNesting must be at least 2");
        Need(s.SizeDuplicateLines >= 4, "PrScan:Scan:SizeDuplicateLines must be at least 4");

        foreach (var origin in o.Extension.AllowedOrigins ?? [])
        {
            var ok = Abs(origin, out var ou) && (ou.Scheme == Uri.UriSchemeHttps || (ou.Scheme == Uri.UriSchemeHttp && ou.IsLoopback))
                && ou.UserInfo.Length == 0 && string.Equals(ou.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase);
            Need(ok, "PrScan:Extension:AllowedOrigins entries must be an https origin such as https://tfs.example.com (no path, no trailing slash; http only for localhost)");
        }

        var sm = o.Smtp;
        if (sm.Host.Length > 0 || sm.From.Length > 0)
        {
            Need(sm.Host.Length > 0 && Uri.CheckHostName(sm.Host) != UriHostNameType.Unknown, "PrScan:Smtp:Host must be a host name or address");
            Need(sm.Port is >= 1 and <= 65535, "PrScan:Smtp:Port must be 1..65535");
            Need(SmtpOptions.Securities.Contains(sm.Security), "PrScan:Smtp:Security must be StartTls, SslOnConnect or None");
            Need(PrScan.Notifications.Addresses.IsValid(sm.From), "PrScan:Smtp:From must be an email address");
            Need(sm.Security != "None" || sm.AllowInsecureNone || PrScan.Notifications.Addresses.IsLoopbackHost(sm.Host),
                "PrScan:Smtp:Security None sends mail and the password in clear text; it is only allowed for localhost unless PrScan:Smtp:AllowInsecureNone is true");
            Need(sm.User.Length == 0 || sm.Password.Length > 0, "PrScan:Smtp:Password is required when PrScan:Smtp:User is set");
        }

        ValidateOsv(o.Osv, Need, (string? x, out Uri u) => Abs(x, out u));

        // No provider at all is allowed ("No AI": the built-in scanners still run); with providers a default must be named.
        if (o.Providers.Count > 0 || !string.IsNullOrEmpty(o.DefaultProvider))
            Need(o.Providers.ContainsKey(o.DefaultProvider ?? ""), "PrScan:DefaultProvider must name an entry of PrScan:Providers");
        foreach (var (pn, p) in o.Providers)
        {
            var k = $"PrScan:Providers:{pn}";
            Need(Abs(p.BaseUrl, out var bu) || string.IsNullOrEmpty(p.BaseUrl), $"{k}:BaseUrl must be an absolute URL");
            Need(!string.IsNullOrWhiteSpace(p.Model), $"{k}:Model is required");
            Need(p.ContextTokens >= 4000, $"{k}:ContextTokens must be at least 4000");
            Need(p.MaxOutputTokens >= 256 && p.MaxOutputTokens < p.ContextTokens, $"{k}:MaxOutputTokens must be 256 and below ContextTokens");
            Need(p.MaxParallelRequests is null or (>= 1 and <= 32), $"{k}:MaxParallelRequests must be between 1 and 32");
            Need(Efforts.Contains(p.Effort ?? "", StringComparer.OrdinalIgnoreCase), $"{k}:Effort must be one of: {string.Join(", ", Efforts)}");
            Need(p.InputPricePerMillion is null or >= 0, $"{k}:InputPricePerMillion must be 0 or more");
            Need(p.OutputPricePerMillion is null or >= 0, $"{k}:OutputPricePerMillion must be 0 or more");
            Need(p.RequestTimeoutSeconds >= 1, $"{k}:RequestTimeoutSeconds must be at least 1");
            switch (p.Type)
            {
                case "Foundry":
                    Need(!string.IsNullOrWhiteSpace(p.ApiKey), $"{k}:ApiKey is required for Foundry");
                    Need(!string.IsNullOrWhiteSpace(p.Resource) || !string.IsNullOrWhiteSpace(p.BaseUrl), $"{k}: Foundry needs Resource or BaseUrl");
                    // The API key travels in a header, so plain http is only acceptable for the OpenAI type.
                    Need(string.IsNullOrEmpty(p.BaseUrl) || (bu is not null && bu.Scheme == Uri.UriSchemeHttps), $"{k}:BaseUrl must be https for Foundry");
                    break;
                case "OpenAI":
                    Need(bu is not null && (bu.Scheme is "http" or "https"), $"{k}:BaseUrl is required for OpenAI and must be http or https");
                    Need(bu is null || bu.Scheme != Uri.UriSchemeHttp || p.AllowInsecureHttp || bu.IsLoopback,
                        $"{k}:BaseUrl must be https (http is only allowed for localhost, or with {k}:AllowInsecureHttp set to true)");
                    Need(bu is null || bu.UserInfo.Length == 0, $"{k}:BaseUrl must not contain credentials");
                    break;
                default:
                    e.Add($"{k}:Type must be Foundry or OpenAI");
                    break;
            }
        }
        return e.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(e);
    }

    private delegate bool AbsUri(string? s, out Uri u);

    private static void ValidateOsv(OsvOptions v, Action<bool, string> need, AbsUri abs)
    {
        need(abs(v.BaseUrl, out var b) && b.Scheme == Uri.UriSchemeHttps && b.UserInfo.Length == 0, "PrScan:Osv:BaseUrl must be an absolute https URL without credentials");
        need(string.IsNullOrEmpty(v.LocalFolder) || Path.IsPathRooted(v.LocalFolder), "PrScan:Osv:LocalFolder must be an absolute path");
        need(v.EffectiveEcosystems.All(x => Array.Exists(OsvOptions.DefaultEcosystems, d => d == x)), "PrScan:Osv:Ecosystems may only list npm, NuGet, PyPI, Maven and Go");
        need(v.RefreshHours >= 1, "PrScan:Osv:RefreshHours must be at least 1");
        need(v.JitterMinutes >= 0, "PrScan:Osv:JitterMinutes must be 0 or more");
        need(v.StaleAfterDays >= 1, "PrScan:Osv:StaleAfterDays must be at least 1");
        need(v.MaxDownloadMegabytes >= 1, "PrScan:Osv:MaxDownloadMegabytes must be at least 1");
        need(v.MaxEntryMegabytes >= 1, "PrScan:Osv:MaxEntryMegabytes must be at least 1");
        need(v.MaxUncompressedMegabytes >= 1, "PrScan:Osv:MaxUncompressedMegabytes must be at least 1");
        need(v.MaxArchiveEntries >= 1, "PrScan:Osv:MaxArchiveEntries must be at least 1");
        need(v.MaxParallelChecks is >= 1 and <= 64, "PrScan:Osv:MaxParallelChecks must be 1..64");
    }
}
