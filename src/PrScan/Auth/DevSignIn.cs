using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;

namespace PrScan.Auth;

public static class DevSignIn
{
    /// <summary>Only called in Development with PrScan:DevSignIn on; in any other environment the route does not exist.</summary>
    public static void Map(IEndpointRouteBuilder app) =>
        app.MapGet("/dev-signin", async (HttpContext ctx, string? role, string? returnUrl) =>
        {
            var roles = Roles.All.Contains(role ?? "", StringComparer.Ordinal) ? new[] { role! } : [];
            var label = roles.Length == 0 ? "norole" : role!.ToLowerInvariant();
            List<Claim> claims =
            [
                new("sub", "dev-" + label), new("name", "Dev " + label), new("preferred_username", $"dev-{label}@example.test"),
                .. roles.Select(r => new Claim(Roles.RoleClaim, r)),
            ];
            // The cookie's role comes from the users table like for everyone else; a dev user is a row with exactly this role.
            await ctx.RequestServices.GetRequiredService<PrScan.Data.UserStore>().SeedAsync("dev-" + label, "Dev " + label, roles.Length > 0 ? role! : "", ct: ctx.RequestAborted);
            var id = new ClaimsIdentity(claims, "dev", "name", Roles.RoleClaim);
            await ctx.SignInAsync(WebExtensions.CookieScheme, new ClaimsPrincipal(id));
            return Results.Redirect(ReturnUrls.Safe(returnUrl, ctx.Request.PathBase));
        }).AllowAnonymous();
}
