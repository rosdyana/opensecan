using System.Net;
using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using PrScan.Ado;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Tests;

/// <summary>Keeps cookies by hand (the test host runs over https with __Host- cookies) and never follows redirects.</summary>
public sealed class Session(HttpClient http)
{
    public Dictionary<string, string> Cookies { get; } = [];
    public List<string> SetCookieHeaders { get; } = [];

    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req)
    {
        if (Cookies.Count > 0) req.Headers.TryAddWithoutValidation("Cookie", string.Join("; ", Cookies.Select(c => $"{c.Key}={c.Value}")));
        var r = await http.SendAsync(req);
        if (r.Headers.TryGetValues("Set-Cookie", out var sc))
            foreach (var h in sc)
            {
                SetCookieHeaders.Add(h);
                var first = h.Split(';')[0];
                var i = first.IndexOf('=');
                var (n, v) = (first[..i], first[(i + 1)..]);
                if (v.Length == 0 || h.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase)) Cookies.Remove(n);
                else Cookies[n] = v;
            }
        return r;
    }

    public Task<HttpResponseMessage> GetAsync(string url) => SendAsync(new HttpRequestMessage(HttpMethod.Get, url));

    public Task<HttpResponseMessage> PostAsync(string url, IEnumerable<KeyValuePair<string, string>> form) =>
        SendAsync(new HttpRequestMessage(HttpMethod.Post, url) { Content = new FormUrlEncodedContent(form) });

    /// <summary>Takes a token from a page the session may open (the sign-out form in the header carries one) and posts the form.</summary>
    public async Task<HttpResponseMessage> PostWithTokenAsync(string url, IEnumerable<KeyValuePair<string, string>>? form = null, string tokenPage = "/")
    {
        var token = await TokenAsync(tokenPage);
        return await PostAsync(url, [.. form ?? [], new("__RequestVerificationToken", token)]);
    }

    public async Task<string> TokenAsync(string page)
    {
        var html = await (await GetAsync(page)).Content.ReadAsStringAsync();
        var m = Regex.Match(html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"");
        Assert.True(m.Success, "no antiforgery token on " + page);
        return m.Groups[1].Value;
    }

    public async Task<(HttpStatusCode Status, string? Location, string Body)> GetBodyAsync(string url)
    {
        var r = await GetAsync(url);
        return (r.StatusCode, r.Headers.Location?.ToString(), await r.Content.ReadAsStringAsync());
    }
}

/// <summary>The web app with a seeded database, fake Azure DevOps, fake sign-in server, and users made with real cookies.</summary>
public sealed class PagesFixture : IAsyncDisposable
{
    public const string Evil = "<script>alert(1)</script>";
    public const string EvilImg = "\"><img src=x onerror=alert(2)>";

    public Harness H = null!;
    public FakeOidc Oidc = null!;
    public WebApplicationFactory<Program> Factory = null!;
    public string Env = "Production";
    public RecordingRestarter Restarter = new();
    public FakeProbes Probes = new();
    public long GoodScanId, EvilScanId, ErrorScanId;
    public string EvilRepoId = "99999999-9999-4999-8999-999999999999";

    public static async Task<PagesFixture> CreateAsync(string environment = "Production", bool devSignIn = false, bool entra = true,
        string? collectionUrl = null, bool fakeOidc = true, string? pathBase = null, bool adoThrows = false, Dictionary<string, string?>? extraConfig = null, Action<IServiceCollection>? configureServices = null)
    {
        var f = new PagesFixture { H = await Harness.CreateAsync(standardRepo: false), Oidc = await FakeOidc.CreateAsync(), Env = environment };
        f.H.Ado.SourceCommit = new string('a', 40);
        f.Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment(environment);
            b.ConfigureAppConfiguration((_, c) =>
            {
                Dictionary<string, string?> cfg = new()
                {
                    ["PrScan:PublicBaseUrl"] = "https://prscan.test/app",
                    ["PrScan:DataDirectory"] = Path.Combine(f.H.Dir, "data"),
                    ["PrScan:Ado:CollectionUrl"] = collectionUrl ?? f.H.Ado.Url,
                    ["PrScan:Ado:Pat"] = Harness.Pat,
                    ["PrScan:Ado:HookUser"] = "hook",
                    ["PrScan:Ado:HookPassword"] = "hook-password-123456",
                    ["PrScan:Ado:PollSeconds"] = "0",
                    ["PrScan:Ado:RetryBaseDelayMs"] = "1",
                    ["PrScan:DefaultProvider"] = "local",
                    ["PrScan:Providers:local:Type"] = "OpenAI",
                    ["PrScan:Providers:local:BaseUrl"] = f.H.Llm.BaseUrl,
                    ["PrScan:Providers:local:Model"] = "m",
                    ["PrScan:DevSignIn"] = devSignIn ? "true" : "false",
                };
                if (entra)
                {
                    cfg["PrScan:Entra:TenantId"] = FakeOidc.TenantId;
                    cfg["PrScan:Entra:ClientId"] = FakeOidc.ClientId;
                    cfg["PrScan:Entra:ClientSecret"] = FakeOidc.ClientSecret;
                }
                if (extraConfig is not null) foreach (var kv in extraConfig) cfg[kv.Key] = kv.Value;
                c.AddInMemoryCollection(cfg);
            });
            b.ConfigureTestServices(s =>
            {
                s.RemoveAll<IValidateOptions<PrScanOptions>>(); // fake servers are http on loopback; the validators have their own tests
                s.RemoveAll<PrScan.Setup.IAppRestarter>(); // saving settings must not stop the test host
                s.AddSingleton<PrScan.Setup.IAppRestarter>(f.Restarter);
                s.RemoveAll<PrScan.Setup.ISetupProbes>();
                s.AddSingleton<PrScan.Setup.ISetupProbes>(f.Probes);
                s.RemoveAll<IGitRemoteResolver>();
                s.AddSingleton<IGitRemoteResolver>(new LocalResolver(() => f.H.Git.GitDir));
                foreach (var d in s.Where(d => d.ImplementationType == typeof(ScanWorker) || d.ImplementationType == typeof(PollerService)).ToList()) s.Remove(d);
                configureServices?.Invoke(s);
                if (pathBase is not null) s.AddTransient<IStartupFilter>(_ => new PathBaseFilter(pathBase));
                if (adoThrows) { s.RemoveAll<IAdoClient>(); s.AddSingleton(System.Reflection.DispatchProxy.Create<IAdoClient, ThrowingProxy>()); }
                if (fakeOidc)
                    s.PostConfigure<OpenIdConnectOptions>(OpenIdConnectDefaults.AuthenticationScheme, o =>
                    {
                        o.RequireHttpsMetadata = false;
                        o.MetadataAddress = f.Oidc.Url + "/.well-known/openid-configuration";
                        o.ConfigurationManager = new ConfigurationManager<OpenIdConnectConfiguration>(o.MetadataAddress,
                            new OpenIdConnectConfigurationRetriever(), new HttpDocumentRetriever { RequireHttps = false });
                    });
            });
        });
        _ = f.Factory.Server; // starts the host and runs the migrations
        await f.SeedAsync();
        return f;
    }

    public T Get<T>() where T : notnull => Factory.Services.GetRequiredService<T>();

    public Session Anonymous()
    {
        var c = Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri("https://localhost/") });
        return new Session(c);
    }

    /// <summary>A signed-in user with a real auth cookie, minted through the app's own cookie ticket format.</summary>
    public Session As(params string[] roles) => AsNamed("tester@example.test", roles);

    public Session AsNamed(string name, params string[] roles)
    {
        List<Claim> claims = [new("sub", name), new("name", name), new("preferred_username", name), .. roles.Select(r => new Claim("roles", r))];
        var identity = new ClaimsIdentity(claims, "test", "name", "roles");
        var props = new AuthenticationProperties { IssuedUtc = DateTimeOffset.UtcNow, ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) };
        var opts = Get<IOptionsMonitor<CookieAuthenticationOptions>>().Get(CookieAuthenticationDefaults.AuthenticationScheme);
        var value = opts.TicketDataFormat.Protect(new AuthenticationTicket(new ClaimsPrincipal(identity), props, CookieAuthenticationDefaults.AuthenticationScheme));
        // The role comes from the users table on every request: a person made with a cookie needs a row (a role PrScan does not know means no access).
        var role = Roles.All.Reverse().FirstOrDefault(r => roles.Contains(r)) ?? roles.FirstOrDefault() ?? "";
        Get<UserStore>().SeedAsync(name, name, role).GetAwaiter().GetResult();
        var s = Anonymous();
        s.Cookies["__Host-prscan"] = value;
        return s;
    }

    public static FindingRow Finding(string repo, int pr, string fp, string severity, string category, string file, int line, string title, string body,
        string? suggestion = null, string state = "open", bool waived = false, string? waivedBy = null) =>
        new(0, repo, pr, fp, severity, category, file, line, "int x = 1;", title, body, suggestion, true, state, 0, 0, null, null, null,
            waived, waivedBy, false, null, new string('a', 40));

    public async Task<long> AddScanAsync(string repo, int pr, string title, string status, IReadOnlyList<FindingRow> findings,
        IReadOnlyList<SkippedFile>? skipped = null, string? summary = "Looks fine.", string? error = null, string? provider = "local", string? model = "m")
    {
        var store = Get<ScanStore>();
        var made = await store.EnqueueAsync(repo, pr, new string('a', 40), "refs/heads/main", title, "test", false, null);
        var id = made.Scan!.Id;
        var claimed = await store.ClaimNextAsync();
        Assert.Equal(id, claimed!.Id);
        await store.SetProviderAsync(id, provider ?? "", model ?? "");
        if (status == ScanStatus.Error) await store.FinishAsync(id, status, error ?? "boom");
        else
            await store.SaveResultAsync(id, status, summary, status, 1200, 340, 5,
                findings.Select(x => x with { FirstScanId = id, LastScanId = id }).ToList(), skipped ?? [],
                new ScanStore.ReviewRecord(null, "cfg", "full", "first scan", []));
        return id;
    }

    private async Task SeedAsync()
    {
        var repos = Get<RepoStore>();
        await repos.UpsertDiscoveredAsync(H.Ado.RepoId, "proj", "repo");
        await repos.UpdateSettingsAsync(H.Ado.RepoId, true, null, "high", false);
        await repos.UpsertDiscoveredAsync(EvilRepoId, "proj" + Evil, "repo" + EvilImg);
        await repos.UpdateSettingsAsync(EvilRepoId, true, "local", "medium", true);

        GoodScanId = await AddScanAsync(H.Ado.RepoId, H.Ado.PrId, "Add feature", ScanStatus.Failed,
        [
            Finding(H.Ado.RepoId, H.Ado.PrId, "fp1", "high", "security", "src/app.cs", 12, "SQL built from input", "Query uses string concatenation."),
            Finding(H.Ado.RepoId, H.Ado.PrId, "fp2", "low", "maintainability", "src/util.cs", 3, "Magic number", "Use a constant."),
            Finding(H.Ado.RepoId, H.Ado.PrId, "fp3", "medium", "bug", "src/util.cs", 9, "Waived one", "Known.", waived: true, waivedBy: "Alice"),
            Finding(H.Ado.RepoId, H.Ado.PrId, "fp4", "high", "bug", "src/app.cs", 40, "Fixed one", "Was wrong.", state: "fixed"),
        ], [new SkippedFile("package-lock.json", "lock file")]);

        EvilScanId = await AddScanAsync(EvilRepoId, 8, "Title " + Evil, ScanStatus.Failed,
        [
            Finding(EvilRepoId, 8, "fpx1", "critical", "security", "dir/" + EvilImg + ".cs", 5, "Finding " + Evil, "Body " + EvilImg + "\n<b>bold</b> [link](javascript:alert(3)) ![i](http://evil.example/x.png)",
                "Fix " + Evil),
            Finding(EvilRepoId, 8, "fpx2", "low", "bug", "a.cs", 1, "Waived " + Evil, "x", waived: true, waivedBy: "<i>mallory</i>"),
        ], [new SkippedFile("skip/" + Evil + ".bin", "reason " + EvilImg)], summary: "Summary " + Evil + " <iframe src=//evil.example>", provider: "prov" + Evil, model: "mod" + EvilImg);

        ErrorScanId = await AddScanAsync(EvilRepoId, 9, "Errored", ScanStatus.Error, [], error: "Error " + Evil);
    }

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync();
        await Oidc.DisposeAsync();
        await H.DisposeAsync();
    }
}

/// <summary>Plays IIS, which puts the application under a virtual path.</summary>
public sealed class PathBaseFilter(string pathBase) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
    {
        app.UsePathBase(pathBase);
        next(app);
    };
}

/// <summary>An Azure DevOps client whose every call fails with an exception the pages do not expect.</summary>
public class ThrowingProxy : System.Reflection.DispatchProxy
{
    protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args) =>
        throw new InvalidOperationException("boom from the test");
}

/// <summary>Counts restart requests instead of stopping the host.</summary>
public sealed class RecordingRestarter : PrScan.Setup.IAppRestarter
{
    private int _count;
    public int Count => Volatile.Read(ref _count);
    public void Restart() => Interlocked.Increment(ref _count);
}
