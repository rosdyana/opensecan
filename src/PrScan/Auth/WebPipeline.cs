using Microsoft.Extensions.Options;
using PrScan.Options;
using PrScan.Scanning;
using PrScan.Setup;

namespace PrScan.Auth;

/// <summary>The web part of the pipeline, kept here so Program.cs stays short. Order matters.</summary>
public static class WebPipeline
{
    public static WebApplication UsePrScanWeb(this WebApplication app)
    {
        app.UsePrScanSecurityHeaders(hsts: !app.Environment.IsDevelopment());
        if (!app.Environment.IsDevelopment()) app.UseExceptionHandler("/error");
        app.UseStaticFiles(new StaticFileOptions
        {
            OnPrepareResponse = c => c.Context.Response.Headers.CacheControl = "public, max-age=3600",
        });
        // Setup mode: nothing but the setup pages, the liveness check and static files. Pages go to /setup, machines get 503.
        app.Use(async (ctx, next) =>
        {
            var p = ctx.Request.Path;
            if (!ctx.RequestServices.GetRequiredService<SetupState>().SetupMode || p.StartsWithSegments("/setup") || p.StartsWithSegments("/healthz")
                || p.StartsWithSegments("/status") || p.StartsWithSegments("/error"))
            {
                await next();
                return;
            }
            if (p.StartsWithSegments("/hooks") || p.StartsWithSegments("/mcp") || p.StartsWithSegments(ExtApi.Path))
            {
                ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
                return;
            }
            ctx.Response.Redirect(ctx.Request.PathBase + "/setup");
        });
        // Friendly pages for 403/404/400 on the web pages; the hook and the liveness check keep their bare responses.
        app.UseWhen(c => !c.Request.Path.StartsWithSegments(HookEndpoint.Path) && !c.Request.Path.StartsWithSegments("/healthz") && !c.Request.Path.StartsWithSegments("/mcp")
            && !c.Request.Path.StartsWithSegments(ExtApi.Path),
            b => b.UseStatusCodePagesWithReExecute("/status/{0}"));
        app.UseRouting();
        app.UseCors(); // answers preflight requests of /api/ext before authentication; only endpoints with the "ext" policy get CORS headers
        app.UseRateLimiter();
        app.UseAuthentication(); // also answers the sign-in callback
        app.Use(async (ctx, next) =>
        {
            // Unknown paths are 404 for everyone: the fallback policy would otherwise send anonymous users to sign in for pages that do not exist.
            if (ctx.GetEndpoint() is null) { ctx.Response.StatusCode = StatusCodes.Status404NotFound; return; }
            await next();
        });
        app.UseAuthorization();
        return app;
    }

    public static WebApplication MapPrScanWeb(this WebApplication app)
    {
        // The hook has its own authentication and /healthz only says ok; every other endpoint needs a role (fallback policy).
        app.MapGet("/healthz", () => Results.Text("ok")).AllowAnonymous();
        HookEndpoint.Map(app);
        // Wrong methods on the hook keep answering 405 (the automatic 405 endpoint has no anonymous marker, so the fallback policy would catch it).
        app.MapMethods(HookEndpoint.Path, ["GET", "HEAD", "PUT", "PATCH", "DELETE"], (HttpContext c) =>
        {
            c.Response.Headers.Allow = "POST";
            return Results.StatusCode(StatusCodes.Status405MethodNotAllowed);
        }).AllowAnonymous();
        // Personal access token only: the Mcp policy names the Pat scheme, so the cookie never authenticates this endpoint.
        ExtApi.Map(app);
        app.MapMcp("/mcp").RequireAuthorization(Roles.McpPolicy);
        app.MapRazorPages();

        var devSignIn = app.Services.GetRequiredService<IOptions<PrScanOptions>>().Value.DevSignIn;
        if (devSignIn && app.Environment.IsDevelopment()) DevSignIn.Map(app);
        else if (devSignIn) app.Logger.LogWarning("PrScan:DevSignIn is on but the environment is not Development: /dev-signin is not available");
        return app;
    }
}
