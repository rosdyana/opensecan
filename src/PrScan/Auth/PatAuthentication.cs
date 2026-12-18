using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using PrScan.Data;

namespace PrScan.Auth;

/// <summary>
/// Personal access tokens for /mcp. The scheme reads only "Authorization: Bearer prscan_..." and is used only by the Mcp policy,
/// never as a default scheme, so pages stay cookie-only and the cookie never authenticates /mcp.
/// </summary>
public sealed class PatHandler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    AccessTokenStore tokens, UserStore users, TimeProvider time) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "Pat";
    private const string BearerPrefix = "Bearer ";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var header = Request.Headers.Authorization.ToString();
        if (!header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.NoResult();
        var token = header[BearerPrefix.Length..].Trim();
        if (!token.StartsWith(TokenSecrets.Prefix, StringComparison.Ordinal) || token.Length > TokenSecrets.MaxLength)
            return AuthenticateResult.NoResult();

        var hash = TokenSecrets.Hash(token);
        var row = await tokens.FindByHashAsync(hash, Context.RequestAborted);
        if (row is null || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(row.Hash), Encoding.ASCII.GetBytes(hash)))
            return AuthenticateResult.Fail("unknown token");
        if (row.Revoked || row.IsExpired(time.GetUtcNow())) return AuthenticateResult.Fail("expired or revoked token");

        // The role is the owner's CURRENT role in the users table, not the snapshot stored with the token; a disabled or missing owner fails.
        var owner = await users.GetCachedAsync(row.OwnerOid, Context.RequestAborted);
        if (owner is null || owner.Disabled) return AuthenticateResult.Fail("token owner is disabled or unknown");

        await tokens.TouchAsync(row.Id, Context.RequestAborted);
        // The same claim types the cookie principal has, so Roles.cs and the policies work unchanged.
        List<Claim> claims =
        [
            new("oid", row.OwnerOid), new("sub", row.OwnerOid), new("name", row.OwnerName), new("preferred_username", row.OwnerName),
            .. Roles.All.Contains(owner.Role) ? [new Claim(Roles.RoleClaim, owner.Role)] : Array.Empty<Claim>(),
        ];
        var identity = new ClaimsIdentity(claims, SchemeName, "name", Roles.RoleClaim);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    // Plain 401 with a bare Bearer challenge: no resource_metadata, so clients do not start an OAuth flow.
    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.WWWAuthenticate = "Bearer";
        return Task.CompletedTask;
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
