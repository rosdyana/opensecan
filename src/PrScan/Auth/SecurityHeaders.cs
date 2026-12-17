namespace PrScan.Auth;

public static class SecurityHeaders
{
    /// <summary>No inline script or style, no external assets, no framing. Forms post to this site only.</summary>
    public const string Csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; " +
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

    /// <summary>
    /// Set when the response starts, not before the pipeline runs: the exception handler clears the headers of a failed
    /// response, so 500 pages would lose them otherwise. HSTS everywhere except Development.
    /// </summary>
    public static IApplicationBuilder UsePrScanSecurityHeaders(this IApplicationBuilder app, bool hsts) =>
        app.Use((ctx, next) =>
        {
            ctx.Response.OnStarting(() =>
            {
                var h = ctx.Response.Headers;
                h["X-Content-Type-Options"] = "nosniff";
                h["Content-Security-Policy"] = Csp;
                h["Referrer-Policy"] = "no-referrer";
                h["Cross-Origin-Opener-Policy"] = "same-origin";
                if (hsts) h["Strict-Transport-Security"] = "max-age=31536000";
                // Reports hold code snippets: nothing is cached unless a handler (static files, antiforgery) chose its own policy.
                if (!h.ContainsKey("Cache-Control") && !ctx.Request.Path.StartsWithSegments("/healthz")) h["Cache-Control"] = "no-store";
                return Task.CompletedTask;
            });
            return next(ctx);
        });
}
