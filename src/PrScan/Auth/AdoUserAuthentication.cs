using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Auth;

public sealed record AdoUserIdentity(string Id, string Name, string UniqueName);

public enum AdoAccess { Allowed, Denied, Unavailable }

/// <summary>
/// Checks an Azure DevOps access token by using it against the collection (connectionData, then the PR or repository itself).
/// The token goes only to the CollectionUrl host through the host-guarded client; it is neither logged nor stored: caches are
/// keyed by its SHA-256.
/// </summary>
public sealed class AdoUserVerifier(IOptions<PrScanOptions> options, IMemoryCache cache, ILogger<AdoUserVerifier> log)
{
    public const int MaxTokenLength = 8 * 1024, MaxResponseBytes = 256 * 1024;
    public static readonly TimeSpan Success = TimeSpan.FromMinutes(5), Failure = TimeSpan.FromSeconds(30), Transient = TimeSpan.FromSeconds(5);

    private readonly Lazy<HttpClient?> _http = new(() =>
        options.Value.Ado.CollectionUrl.Length == 0 ? null : AdoClient.CreateUserHttpClient(options.Value.Ado));

    private sealed record Verdict(AdoUserIdentity? Identity, bool Unavailable);

    public static string HashOf(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    public async Task<(AdoUserIdentity? Identity, bool Unavailable)> ValidateAsync(string token, CancellationToken ct)
    {
        var key = "adoext:id:" + HashOf(token);
        if (cache.TryGetValue(key, out Verdict? v) && v is not null) return (v.Identity, v.Unavailable);
        var (code, body) = await GetAsync(token, "_apis/connectionData", versioned: false, wantBody: true, ct);
        v = code switch
        {
            200 when Parse(body) is { } id => new Verdict(id, false),
            null => new Verdict(null, true),
            _ => new Verdict(null, false),
        };
        cache.Set(key, v, v.Identity is not null ? Success : v.Unavailable ? Transient : Failure);
        return (v.Identity, v.Unavailable);
    }

    public Task<AdoAccess> CanReadPullRequestAsync(string token, string repoId, int prId, CancellationToken ct) =>
        AccessAsync(token, $"pr:{repoId}:{prId}", $"_apis/git/repositories/{Uri.EscapeDataString(repoId)}/pullrequests/{prId}", ct);

    public Task<AdoAccess> CanReadRepositoryAsync(string token, string repoId, CancellationToken ct) =>
        AccessAsync(token, $"repo:{repoId}", $"_apis/git/repositories/{Uri.EscapeDataString(repoId)}", ct);

    private async Task<AdoAccess> AccessAsync(string token, string resource, string path, CancellationToken ct)
    {
        var key = "adoext:acc:" + HashOf(token) + ":" + resource;
        if (cache.TryGetValue(key, out AdoAccess cached)) return cached;
        var (code, _) = await GetAsync(token, path, versioned: true, wantBody: false, ct);
        var r = code is null ? AdoAccess.Unavailable : code == 200 ? AdoAccess.Allowed : AdoAccess.Denied;
        cache.Set(key, r, r == AdoAccess.Allowed ? Success : r == AdoAccess.Denied ? Failure : Transient);
        return r;
    }

    /// <summary>Status code (null when Azure DevOps could not be reached or answered with too much) and, if wanted, the capped body.</summary>
    private async Task<(int? Code, string? Body)> GetAsync(string token, string path, bool versioned, bool wantBody, CancellationToken ct)
    {
        var http = _http.Value;
        if (http is null) return (null, null);
        var url = path + (versioned ? "?api-version=" + Uri.EscapeDataString(options.Value.Ado.ApiVersion) : "");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            if (!wantBody || code != 200) return (code, null);
            await using var s = await resp.Content.ReadAsStreamAsync(ct);
            var buf = new byte[MaxResponseBytes + 1];
            var n = 0;
            while (n < buf.Length && await s.ReadAsync(buf.AsMemory(n), ct) is > 0 and var got) n += got;
            return n > MaxResponseBytes ? (null, null) : (code, Encoding.UTF8.GetString(buf, 0, n));
        }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException or AdoException && !ct.IsCancellationRequested)
        {
            // The message of these exceptions never holds the token (it is only in a header), and it is not logged here anyway.
            log.LogWarning("Azure DevOps could not be reached for an extension request ({Kind})", e.GetType().Name);
            return (null, null);
        }
    }

    private static AdoUserIdentity? Parse(string? body)
    {
        if (string.IsNullOrWhiteSpace(body)) return null;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (!doc.RootElement.TryGetProperty("authenticatedUser", out var u) || u.ValueKind != JsonValueKind.Object) return null;
            string? Str(JsonElement e, string n) => e.TryGetProperty(n, out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
            var id = Str(u, "id");
            if (string.IsNullOrEmpty(id)) return null;
            string? account = null;
            if (u.TryGetProperty("properties", out var props) && props.ValueKind == JsonValueKind.Object
                && props.TryGetProperty("Account", out var acc) && acc.ValueKind == JsonValueKind.Object)
                account = Str(acc, "$value");
            var name = Str(u, "providerDisplayName") ?? Str(u, "customDisplayName") ?? Str(u, "displayName") ?? account ?? id;
            return new AdoUserIdentity(id, name, account ?? Str(u, "uniqueName") ?? name);
        }
        catch (JsonException) { return null; }
    }
}

/// <summary>
/// The "AdoUser" scheme: an Azure DevOps access token as a Bearer token. Used only by the "AdoExt" policy on /api/ext, it is not the
/// default scheme, so pages stay on the cookie and /mcp stays on the PrScan token.
/// </summary>
public sealed class AdoUserHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    AdoUserVerifier verifier) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "AdoUser", PolicyName = "AdoExt";
    private const string BearerPrefix = "Bearer ";

    public static string? TokenFrom(HttpRequest request)
    {
        var header = request.Headers.Authorization.ToString();
        return header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase) ? header[BearerPrefix.Length..].Trim() : null;
    }

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var token = TokenFrom(Request);
        if (string.IsNullOrEmpty(token)) return AuthenticateResult.NoResult();
        // A PrScan token is not an Azure DevOps token and must never work here (nor be forwarded to Azure DevOps).
        if (token.StartsWith(TokenSecrets.Prefix, StringComparison.Ordinal) || token.Length > AdoUserVerifier.MaxTokenLength)
            return AuthenticateResult.Fail("not an Azure DevOps token");
        var (identity, unavailable) = await verifier.ValidateAsync(token, Context.RequestAborted);
        if (identity is null) return AuthenticateResult.Fail(unavailable ? "Azure DevOps could not be reached" : "token rejected");
        List<Claim> claims = [new("ado-id", identity.Id), new("name", identity.Name), new("ado-unique-name", identity.UniqueName)];
        var id = new ClaimsIdentity(claims, SchemeName, "name", Roles.RoleClaim); // no PrScan role claims
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(id), SchemeName));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Response.WriteAsJsonAsync(new { error = "A valid Azure DevOps access token is required." });
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Response.WriteAsJsonAsync(new { error = "Forbidden." });
    }
}
