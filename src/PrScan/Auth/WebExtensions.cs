using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using PrScan.Data;
using PrScan.Options;
using PrScan.Scanning;
using PrScan.Setup;

namespace PrScan.Auth;

public static class WebExtensions
{
    public const string CookieScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    public const string OidcScheme = OpenIdConnectDefaults.AuthenticationScheme;
    /// <summary>Authentication property set by /signin when the setup cookie was present; read after the token is validated.</summary>
    public const string SetupProofItem = "prscan.setup";

    /// <summary>A copy of the principal whose only role claim is the given PrScan role (none when it is not one of the three).</summary>
    public static ClaimsPrincipal WithRole(ClaimsPrincipal p, string role)
    {
        var src = p.Identities.First();
        var claims = src.Claims.Where(c => c.Type != Roles.RoleClaim).ToList();
        if (Roles.All.Contains(role, StringComparer.Ordinal)) claims.Add(new Claim(Roles.RoleClaim, role));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, src.AuthenticationType, src.NameClaimType, Roles.RoleClaim));
    }

    /// <summary>Sign-in, roles, cookies, data protection and Razor Pages. Settings are read lazily so tests and IIS config both work.</summary>
    public static IServiceCollection AddPrScanWeb(this IServiceCollection s, IHostEnvironment env)
    {
        s.AddSingleton<IValidateOptions<PrScanOptions>>(new EntraOptionsValidator(env));
        s.AddSingleton<WebQueries>();
        s.AddSingleton<UserProvisioning>();
        s.AddAuthorization(o => { Roles.AddPolicies(o); ExtApi.AddPolicies(o); });
        s.AddSingleton<AdoUserVerifier>();

        s.AddAuthentication(o =>
            {
                o.DefaultScheme = CookieScheme;
                o.DefaultChallengeScheme = CookieScheme; // anonymous users go to /signin, the only place that starts the OIDC flow
            })
            .AddScheme<AuthenticationSchemeOptions, PatHandler>(PatHandler.SchemeName, null)
            .AddScheme<AuthenticationSchemeOptions, AdoUserHandler>(AdoUserHandler.SchemeName, null)
            .AddCookie(CookieScheme, o =>
            {
                o.Cookie.Name = "__Host-prscan";
                o.Cookie.Path = "/"; // the __Host- prefix requires it, also under an IIS sub-path
                o.Cookie.HttpOnly = true;
                o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.ExpireTimeSpan = TimeSpan.FromHours(8);
                o.SlidingExpiration = false;
                o.LoginPath = "/signin";
                o.ReturnUrlParameter = "returnUrl";
                o.Events.OnRedirectToAccessDenied = ctx =>
                {
                    ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Auth")
                        .LogWarning("access denied: user {User}, path {Path}, remote {Remote}",
                            ctx.HttpContext.User.Identity?.IsAuthenticated == true ? ctx.HttpContext.User.Actor() : "anonymous",
                            ctx.Request.Path.Value, ctx.HttpContext.Connection.RemoteIpAddress);
                    ctx.Response.StatusCode = StatusCodes.Status403Forbidden; // the status page explains it
                    return Task.CompletedTask;
                };
                // The role is read from the users table (cached a few seconds) on every request, so a change by an Admin applies
                // at once and a disabled or removed person is signed out. The role claims in the cookie are never trusted.
                o.Events.OnValidatePrincipal = async ctx =>
                {
                    var users = ctx.HttpContext.RequestServices.GetRequiredService<UserStore>();
                    var row = ctx.Principal is null ? null : await users.GetCachedAsync(ctx.Principal.OwnerId(), ctx.HttpContext.RequestAborted);
                    if (row is null || row.Disabled)
                    {
                        ctx.RejectPrincipal();
                        await ctx.HttpContext.SignOutAsync(CookieScheme);
                        return;
                    }
                    ctx.ReplacePrincipal(WithRole(ctx.Principal!, row.Role));
                };
                o.Events.OnSignedIn = async ctx =>
                {
                    var audit = ctx.HttpContext.RequestServices.GetRequiredService<AuditStore>();
                    var roles = ctx.Principal!.Claims.Where(c => c.Type == Roles.RoleClaim).Select(c => c.Value).ToArray();
                    var granted = roles.Where(r => Roles.All.Contains(r)).ToArray();
                    await audit.AddAsync(ctx.Principal.AuditActor(), granted.Length > 0 ? "signin" : "signin-no-role",
                        granted.Length > 0 ? "roles: " + string.Join(",", granted) : "signed in without a PrScan role", ctx.HttpContext.RequestAborted);
                };
            })
            .AddOpenIdConnect(OidcScheme, o =>
            {
                o.SignInScheme = CookieScheme;
                o.ResponseType = "code";
                o.ResponseMode = "query"; // the callback is a top-level GET, so Lax cookies are enough
                o.UsePkce = true;
                o.CallbackPath = "/signin-oidc";
                // Sign-out is local only: switch off the handler's own remote sign-out and sign-out callback endpoints.
                o.RemoteSignOutPath = PathString.Empty;
                o.SignedOutCallbackPath = PathString.Empty;
                o.Scope.Clear();
                o.Scope.Add("openid");
                o.Scope.Add("profile");
                o.SaveTokens = false;
                o.GetClaimsFromUserInfoEndpoint = false;
                o.MapInboundClaims = false;
                foreach (var c in new[] { o.CorrelationCookie, o.NonceCookie })
                {
                    c.Path = "/";
                    c.SecurePolicy = CookieSecurePolicy.Always;
                    c.SameSite = SameSiteMode.Lax;
                    c.HttpOnly = true;
                }
                o.CorrelationCookie.Name = "__Host-prscan-corr.";
                o.NonceCookie.Name = "__Host-prscan-nonce.";
                o.Events.OnTokenValidated = async ctx =>
                {
                    var sp = ctx.HttpContext.RequestServices;
                    var tenant = sp.GetRequiredService<IOptions<PrScanOptions>>().Value.Entra.TenantId;
                    if (!string.Equals(ctx.Principal?.FindFirst("tid")?.Value, tenant, StringComparison.OrdinalIgnoreCase))
                    {
                        ctx.Fail("The token is from another tenant");
                        return;
                    }
                    // The setup flag set at /signin (same-site, so the Strict cookie was sent) or the cookie itself when it is present here.
                    var proof = ctx.Properties?.Items.TryGetValue(SetupProofItem, out var flag) == true && flag == "1"
                        || sp.GetRequiredService<SetupProof>().IsValid(ctx.Request);
                    var role = await sp.GetRequiredService<UserProvisioning>().SignInAsync(ctx.Principal!, proof, ctx.HttpContext.RequestAborted);
                    if (role is null) { ctx.Fail("This account is disabled"); return; }
                    ctx.Principal = WithRole(ctx.Principal!, role); // Entra's own "roles" claims are dropped
                };
                o.Events.OnRemoteFailure = async ctx =>
                {
                    ctx.HandleResponse();
                    var audit = ctx.HttpContext.RequestServices.GetRequiredService<AuditStore>();
                    await audit.AddAsync("anonymous", "signin-failed", ctx.Failure?.GetType().Name ?? "unknown", ctx.HttpContext.RequestAborted);
                    ctx.Response.Redirect(ctx.Request.PathBase + "/auth-error");
                };
            });

        s.AddOptions<OpenIdConnectOptions>(OidcScheme).Configure<IOptions<PrScanOptions>>((o, po) =>
        {
            var x = po.Value.Entra;
            // Placeholders keep the handler's own validation quiet when sign-in is not configured (Development with dev sign-in).
            // /signin never starts the flow in that state.
            var configured = x.IsConfigured();
            o.Authority = configured ? x.Authority() : "https://login.microsoftonline.com/organizations/v2.0";
            o.ClientId = configured ? x.ClientId : "unconfigured";
            o.ClientSecret = configured ? x.ClientSecret : "unconfigured";
            o.TokenValidationParameters = new TokenValidationParameters
            {
                NameClaimType = "name",
                RoleClaimType = Roles.RoleClaim,
                ValidateIssuer = true,
                ValidIssuer = o.Authority,
                ValidateAudience = true,
                ValidAudience = o.ClientId,
                ValidateLifetime = true,
                ValidateIssuerSigningKey = true,
                RequireSignedTokens = true,
                RequireExpirationTime = true,
                ClockSkew = TimeSpan.FromMinutes(2),
            };
        });

        s.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            // Azure DevOps posts every hook (PR created/updated and, since F41, every PR comment) from one address, so requests that
            // carry the hook credentials get ten times the limit in their own partition; requests without them keep the base limit.
            o.AddPolicy(HookEndpoint.RateLimitPolicy, ctx =>
            {
                var ado = ctx.RequestServices.GetRequiredService<IOptions<PrScanOptions>>().Value.Ado;
                var authed = HookEndpoint.Authorized(ctx.Request.Headers.Authorization.ToString(), ado);
                var limit = Math.Max(1, ado.HookRequestsPerMinute);
                return RateLimitPartition.GetFixedWindowLimiter(
                    (authed ? "hook:" : "anon:") + (ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown"),
                    _ => new FixedWindowRateLimiterOptions
                    {
                        PermitLimit = authed ? limit * 10 : limit,
                        Window = TimeSpan.FromMinutes(1),
                        QueueLimit = 0,
                    });
            });
            ExtApi.AddRateLimit(o);
        });

        s.AddCors();
        s.AddOptions<Microsoft.AspNetCore.Cors.Infrastructure.CorsOptions>().Configure<IOptions<PrScanOptions>>((c, po) =>
            c.AddPolicy(ExtApi.CorsPolicy, b => b
                .WithOrigins(po.Value.Extension.EffectiveOrigins(po.Value.Ado))
                .WithMethods("GET", "POST")
                .WithHeaders("Authorization", "Content-Type")
                .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));

        s.AddAntiforgery(o =>
        {
            o.Cookie.Name = "__Host-prscan-af";
            o.Cookie.Path = "/";
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            o.Cookie.SameSite = SameSiteMode.Strict;
        });

        // Keys live in the data directory so they survive restarts and recycles; on Windows they are DPAPI-protected (machine scope,
        // so the app pool needs no loaded user profile). The folder ACL is the second layer.
        s.AddDataProtection().SetApplicationName("PrScan");
        s.AddOptions<KeyManagementOptions>().Configure<IOptions<PrScanOptions>, ILoggerFactory>((k, po, lf) =>
        {
            k.XmlRepository = new FileSystemXmlRepository(new DirectoryInfo(Path.Combine(po.Value.DataDirectory, "keys")), lf);
            if (OperatingSystem.IsWindows()) k.XmlEncryptor = new DpapiXmlEncryptor(protectToLocalMachine: true, lf);
        });

        s.AddRazorPages();
        s.AddHttpContextAccessor();
        s.AddMcpServer().WithHttpTransport(o => o.Stateless = true).WithTools<PrScan.Mcp.PrScanTools>();
        return s;
    }
}
