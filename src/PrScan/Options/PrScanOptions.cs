namespace PrScan.Options;

public sealed class PrScanOptions
{
    public const string Section = "PrScan";

    public string PublicBaseUrl { get; set; } = "";
    public string DataDirectory { get; set; } = "";
    public AdoOptions Ado { get; set; } = new();
    public ScanOptions Scan { get; set; } = new();
    public string DefaultProvider { get; set; } = "";
    public Dictionary<string, ProviderOptions> Providers { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public EntraOptions Entra { get; set; } = new();
    public OsvOptions Osv { get; set; } = new();
    /// <summary>Development only: maps /dev-signin. Ignored (with a warning) in every other environment.</summary>
    public bool DevSignIn { get; set; }
    public ExtensionOptions Extension { get; set; } = new();
    public SmtpOptions Smtp { get; set; } = new();
    public NotifyOptions Notify { get; set; } = new();
}

public sealed class ExtensionOptions
{
    /// <summary>Origins (scheme://host[:port]) allowed to call /api/ext from a browser. Null means the origin of Ado:CollectionUrl.</summary>
    public string[]? AllowedOrigins { get; set; }

    public string[] EffectiveOrigins(AdoOptions ado)
    {
        if (AllowedOrigins is not null) return AllowedOrigins;
        return Uri.TryCreate(ado.CollectionUrl, UriKind.Absolute, out var u) ? [u.GetLeftPart(UriPartial.Authority)] : [];
    }
}

public sealed class AdoOptions
{
    public string CollectionUrl { get; set; } = "";
    public string Pat { get; set; } = "";
    public string ApiVersion { get; set; } = "7.1";
    public string HookUser { get; set; } = "";
    public string HookPassword { get; set; } = "";
    /// <summary>Hook requests without valid credentials allowed per remote IP and minute (more get 429); requests with the hook credentials get ten times this.</summary>
    public int HookRequestsPerMinute { get; set; } = 60;
    public int PollSeconds { get; set; } = 30;
    public int RetryBaseDelayMs { get; set; } = 500;
}

public sealed class ScanOptions
{
    public static readonly string[] DefaultSkipGlobs =
    [
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "packages.lock.json", "composer.lock", "Cargo.lock",
        "go.sum", "poetry.lock", "Gemfile.lock", "*.lock",
        "*.min.js", "*.min.css", "*.map",
        "*.g.cs", "*.g.i.cs", "*.Designer.cs", "*.generated.*", "*.pb.go",
        "**/node_modules/**", "**/vendor/**", "**/bin/**", "**/obj/**", "**/dist/**",
    ];

    public int MaxParallel { get; set; } = 2;
    public int TimeoutMinutes { get; set; } = 20;
    public int MaxDiffTokens { get; set; } = 200_000;
    public int MaxToolCalls { get; set; } = 60;
    public long MaxTotalTokens { get; set; } = 2_000_000;
    public int RetentionDays { get; set; } = 180;
    /// <summary>Time one built-in scanner may take; a scanner that runs over makes the scan an error.</summary>
    public int ScannerTimeoutSeconds { get; set; } = 60;
    /// <summary>Largest file a built-in scanner reads. Larger files are listed as not scanned.</summary>
    public long MaxScanFileBytes { get; set; } = 4 * 1024 * 1024;
    /// <summary>A file with a longer line is only partly scanned and is listed as such.</summary>
    public int MaxScanLineChars { get; set; } = 20_000;
    /// <summary>F76: most quality comment threads per PR, from all sources together. 0 means none.</summary>
    public int MaxQualityComments { get; set; } = 10;
    public int SizeMaxFileLines { get; set; } = 1000;
    public int SizeMaxFunctionLines { get; set; } = 100;
    public int SizeMaxNesting { get; set; } = 5;
    public int SizeDuplicateLines { get; set; } = 10;
    /// <summary>When set, replaces the defaults completely (the configuration binder would otherwise append).</summary>
    public string[]? SkipGlobs { get; set; }
    public string[] EffectiveSkipGlobs => SkipGlobs ?? DefaultSkipGlobs;
}

public sealed class ProviderOptions
{
    /// <summary>"Foundry" or "OpenAI".</summary>
    public string Type { get; set; } = "";
    public string? BaseUrl { get; set; }
    /// <summary>Allows a plain http BaseUrl on a non-loopback host (OpenAI type only). Off by default: code and the API key would travel unencrypted.</summary>
    public bool AllowInsecureHttp { get; set; }
    public string? Resource { get; set; }
    public string? ApiKey { get; set; }
    public string Model { get; set; } = "";
    public int ContextTokens { get; set; } = 100_000;
    public int MaxOutputTokens { get; set; } = 16_000;
    public int RequestTimeoutSeconds { get; set; } = 300;
    public string Effort { get; set; } = "high";
    /// <summary>Requests in flight at once, shared by every scan. Unset means 4 for Foundry and 1 for the OpenAI type.</summary>
    public int? MaxParallelRequests { get; set; }
    /// <summary>Optional price per million input tokens, in any currency; only used for the cost estimate on the trends page.</summary>
    public decimal? InputPricePerMillion { get; set; }
    public decimal? OutputPricePerMillion { get; set; }

    public int EffectiveMaxParallelRequests => MaxParallelRequests ?? (Type == "Foundry" ? 4 : 1);
}

/// <summary>Microsoft Entra ID app registration (single tenant). No defaults: the values come from settings outside the repo.</summary>
public sealed class EntraOptions
{
    public string TenantId { get; set; } = "";
    public string ClientId { get; set; } = "";
    public string ClientSecret { get; set; } = "";
}

/// <summary>Local copy of the OSV vulnerability database used by the dependency scanner.</summary>
public sealed class OsvOptions
{
    public static readonly string[] DefaultEcosystems = ["npm", "NuGet", "PyPI", "Maven", "Go"];

    /// <summary>The daily refresh job runs only when this is true. Imports from <see cref="LocalFolder"/> can always be triggered by code.</summary>
    public bool Enabled { get; set; }
    /// <summary>https only. The host is taken from here and redirects to another host are refused.</summary>
    public string BaseUrl { get; set; } = "https://osv-vulnerabilities.storage.googleapis.com";
    /// <summary>When set, archives are imported from this folder ({Ecosystem}/all.zip or {Ecosystem}.zip) and nothing is downloaded.</summary>
    public string? LocalFolder { get; set; }
    /// <summary>When set, replaces the default list completely.</summary>
    public string[]? Ecosystems { get; set; }
    public string[] EffectiveEcosystems => Ecosystems ?? DefaultEcosystems;
    public int RefreshHours { get; set; } = 24;
    public int JitterMinutes { get; set; } = 30;
    public int StaleAfterDays { get; set; } = 7;
    public int MaxDownloadMegabytes { get; set; } = 2048;
    public int MaxEntryMegabytes { get; set; } = 16;
    public int MaxUncompressedMegabytes { get; set; } = 16384;
    public int MaxArchiveEntries { get; set; } = 2_000_000;
    public int MaxParallelChecks { get; set; } = 8;
}

public sealed class SmtpOptions
{
    public static readonly string[] Securities = ["StartTls", "SslOnConnect", "None"];

    public string Host { get; set; } = "";
    public int Port { get; set; } = 587;
    /// <summary>StartTls, SslOnConnect or None. None is only accepted for a loopback host unless AllowInsecureNone is set.</summary>
    public string Security { get; set; } = "StartTls";
    public bool AllowInsecureNone { get; set; }
    public string User { get; set; } = "";
    public string Password { get; set; } = "";
    public string From { get; set; } = "";
    public bool Configured => Host.Length > 0 && From.Length > 0;
}

public sealed class NotifyOptions
{
    /// <summary>Test-only: accept an http webhook URL when the host is loopback. Leave off in production.</summary>
    public bool AllowHttpLoopbackWebhook { get; set; }
    public int RetryBaseDelayMs { get; set; } = 2000;
    public int TimeoutSeconds { get; set; } = 10;
}
