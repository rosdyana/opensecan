using System.Collections.Specialized;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace PrScan.Tests;

/// <summary>
/// A stand-in for the Entra ID endpoints: discovery, signing keys and the token endpoint. The test sets what the next id_token
/// looks like (a good one by default) and then breaks one claim at a time.
/// </summary>
public sealed class FakeOidc : LoopbackServer
{
    public const string TenantId = "11111111-aaaa-4aaa-8aaa-111111111111";
    public const string ClientId = "22222222-bbbb-4bbb-8bbb-222222222222";
    public const string ClientSecret = "fake-client-secret-for-tests";

    private readonly RSA _rsa = RSA.Create(2048);
    private readonly RSA _otherRsa = RSA.Create(2048);
    private readonly string _kid = "test-key-1";

    public string Issuer { get; set; } = $"https://login.microsoftonline.com/{TenantId}/v2.0";
    /// <summary>When set, the token carries this issuer while the discovery document keeps the real one.</summary>
    public string? TokenIssuer { get; set; }
    public string Audience { get; set; } = ClientId;
    public string Tid { get; set; } = TenantId;
    public string[] AppRoles { get; set; } = ["Admin"];
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromHours(1);
    public bool SignWithOtherKey { get; set; }
    public string? NonceOverride { get; set; }
    public bool OmitNonce { get; set; }
    public string Oid { get; set; } = "object-1";
    public string UserName { get; set; } = "alice@example.test";

    /// <summary>The nonce of the latest authorization request; the test copies it here from the redirect.</summary>
    public string Nonce { get; set; } = "";
    public List<NameValueCollection> TokenRequests { get; } = [];

    public static Task<FakeOidc> CreateAsync() => new FakeOidc().StartAsync<FakeOidc>();

    protected override async Task HandleAsync(HttpContext ctx, string body)
    {
        var path = ctx.Request.Path.Value!;
        if (path == "/.well-known/openid-configuration")
        {
            await Json(ctx, new
            {
                issuer = Issuer,
                authorization_endpoint = Url + "/authorize",
                token_endpoint = Url + "/token",
                jwks_uri = Url + "/keys",
                response_types_supported = new[] { "code", "id_token" },
                subject_types_supported = new[] { "pairwise" },
                id_token_signing_alg_values_supported = new[] { "RS256" },
                token_endpoint_auth_methods_supported = new[] { "client_secret_post" },
            });
            return;
        }
        if (path == "/keys")
        {
            var p = _rsa.ExportParameters(false);
            await Json(ctx, new
            {
                keys = new[]
                {
                    new { kty = "RSA", use = "sig", alg = "RS256", kid = _kid, n = Base64UrlEncoder.Encode(p.Modulus), e = Base64UrlEncoder.Encode(p.Exponent) },
                },
            });
            return;
        }
        if (path == "/token" && ctx.Request.Method == "POST")
        {
            var form = System.Web.HttpUtility.ParseQueryString(body);
            lock (TokenRequests) TokenRequests.Add(form);
            await Json(ctx, new { token_type = "Bearer", expires_in = 3600, access_token = "fake-access-token-never-used", id_token = IdToken() });
            return;
        }
        await Json(ctx, new { }, 404);
    }

    public string IdToken()
    {
        var now = DateTime.UtcNow;
        Dictionary<string, object> claims = new()
        {
            ["sub"] = "subject-1", ["oid"] = Oid, ["tid"] = Tid, ["name"] = "Alice Example", ["preferred_username"] = UserName,
            ["roles"] = AppRoles, ["ver"] = "2.0",
        };
        if (!OmitNonce) claims["nonce"] = NonceOverride ?? Nonce;
        var key = new RsaSecurityKey(SignWithOtherKey ? _otherRsa : _rsa) { KeyId = _kid };
        return new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = TokenIssuer ?? Issuer,
            Audience = Audience,
            Claims = claims,
            IssuedAt = now,
            NotBefore = new[] { now.AddMinutes(-1), now.Add(Lifetime).AddMinutes(-1) }.Min(),
            Expires = now.Add(Lifetime),
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
    }
}
