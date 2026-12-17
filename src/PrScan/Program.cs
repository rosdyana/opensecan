using PrScan;
using PrScan.Scanning;

System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
System.Globalization.CultureInfo.DefaultThreadCurrentUICulture = System.Globalization.CultureInfo.InvariantCulture;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddPrScan(builder.Configuration);

var app = builder.Build();

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'";
    if (!app.Environment.IsDevelopment()) h["Strict-Transport-Security"] = "max-age=31536000";
    await next();
});

// Stage A exposes nothing else: no static files, no pages. Sign-in (Auth/), Razor pages (Pages/) and the
// admin area come in stage B and must keep the hook and /healthz anonymous.
app.MapGet("/healthz", () => Results.Text("ok"));
HookEndpoint.Map(app);

app.Run();

public partial class Program;
