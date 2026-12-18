using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Tests;

public sealed class WebFixture : IAsyncDisposable
{
    public Harness H = null!;
    public WebApplicationFactory<Program> Factory = null!;

    public static async Task<WebFixture> CreateAsync(string environment)
    {
        var f = new WebFixture { H = await Harness.CreateAsync(standardRepo: false) };
        f.Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment(environment);
            b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["PrScan:PublicBaseUrl"] = "https://prscan.test/app",
                ["PrScan:DataDirectory"] = Path.Combine(f.H.Dir, "data"),
                ["PrScan:Ado:CollectionUrl"] = f.H.Ado.Url,
                ["PrScan:Ado:Pat"] = Harness.Pat,
                ["PrScan:Ado:HookUser"] = "hook",
                ["PrScan:Ado:HookPassword"] = "hook-password-123456",
                ["PrScan:Ado:PollSeconds"] = "0",
                ["PrScan:DefaultProvider"] = "local",
                ["PrScan:Providers:local:Type"] = "OpenAI",
                ["PrScan:Providers:local:BaseUrl"] = f.H.Llm.BaseUrl,
                ["PrScan:Providers:local:Model"] = "m",
                ["PrScan:Entra:TenantId"] = FakeOidc.TenantId, // not in setup mode: the hook and the pages answer
                ["PrScan:Entra:ClientId"] = FakeOidc.ClientId,
                ["PrScan:Entra:ClientSecret"] = FakeOidc.ClientSecret,
            }));
            b.ConfigureTestServices(s =>
            {
                s.RemoveAll<IValidateOptions<PrScanOptions>>(); // fake servers are http on loopback
                s.RemoveAll<IGitRemoteResolver>();
                s.AddSingleton<IGitRemoteResolver>(new LocalResolver(() => f.H.Git.GitDir));
                // Keep scans queued so tests can look at them.
                foreach (var d in s.Where(d => d.ImplementationType == typeof(ScanWorker) || d.ImplementationType == typeof(PollerService)).ToList()) s.Remove(d);
            });
        });
        return f;
    }

    public HttpClient Client(string? user = "hook", string pass = "hook-password-123456")
    {
        var c = Factory.CreateClient();
        if (user is not null) c.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{pass}")));
        return c;
    }

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync();
        await H.DisposeAsync();
    }
}

public class HookTests : IAsyncLifetime
{
    private WebFixture _f = null!;
    public async ValueTask InitializeAsync()
    {
        _f = await WebFixture.CreateAsync("Production");
        _f.H.Ado.SourceCommit = new string('a', 40);
        _ = _f.Factory.Server; // start the host (migrations run on start)
        var repos = _f.Factory.Services.GetRequiredService<RepoStore>();
        await repos.UpsertDiscoveredAsync(_f.H.Ado.RepoId, "proj", "repo");
        await repos.UpdateSettingsAsync(_f.H.Ado.RepoId, true, null, "high", false);
    }
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    private static StringContent Payload(string repoId, int pr) =>
        new("{\"eventType\":\"git.pullrequest.created\",\"resource\":{\"pullRequestId\":" + pr + ",\"repository\":{\"id\":\"" + repoId + "\"}}}", Encoding.UTF8, "application/json");

    [Fact]
    public async Task Hook_requires_the_right_basic_credentials()
    {
        var url = "/hooks/azure-devops";
        Assert.Equal(HttpStatusCode.Unauthorized, (await _f.Client(null).PostAsync(url, Payload("x", 1))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _f.Client("hook", "wrong-password-123456").PostAsync(url, Payload("x", 1))).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _f.Client("other", "hook-password-123456").PostAsync(url, Payload("x", 1))).StatusCode);
        var r = await _f.Client(null).PostAsync(url, Payload("x", 1));
        Assert.Contains("Basic", r.Headers.WwwAuthenticate.ToString());
        Assert.Equal(HttpStatusCode.Accepted, (await _f.Client().PostAsync(url, Payload("unknown-repo", 1))).StatusCode);
        Assert.False(HookEndpoint.Authorized("Basic !!!notbase64", new AdoOptions { HookUser = "hook", HookPassword = "hook-password-123456" }));
    }

    [Fact]
    public async Task Hook_enqueues_a_scan_for_a_known_repo_using_only_ids_and_ignores_unknown_ones()
    {
        var scans = _f.Factory.Services.GetRequiredService<ScanStore>();
        // The payload claims a commit and a title; they must be ignored in favour of what Azure DevOps says.
        var body = "{\"resource\":{\"pullRequestId\":7,\"title\":\"EVIL\",\"lastMergeSourceCommit\":{\"commitId\":\"" + new string('b', 40) + "\"},\"repository\":{\"id\":\"" + _f.H.Ado.RepoId + "\"}}}";
        var r = await _f.Client().PostAsync("/hooks/azure-devops", new StringContent(body, Encoding.UTF8, "application/json"));
        Assert.Equal(HttpStatusCode.Accepted, r.StatusCode);
        var s = await scans.LatestForPrAsync(_f.H.Ado.RepoId, 7);
        Assert.Equal(new string('a', 40), s!.SourceCommit);
        Assert.Equal("Add feature", s.Title);

        await _f.Client().PostAsync("/hooks/azure-devops", Payload("99999999-9999-9999-9999-999999999999", 3));
        Assert.Null(await scans.LatestForPrAsync("99999999-9999-9999-9999-999999999999", 3));
        // Repeated hook for the same commit is a no-op.
        await _f.Client().PostAsync("/hooks/azure-devops", Payload(_f.H.Ado.RepoId, 7));
        Assert.Equal(1, (await scans.ListAsync(null, null, null, null, 10, 0)).Total);
    }

    [Fact]
    public async Task Hook_answers_429_after_the_per_minute_limit_and_signed_in_hooks_get_ten_times_it()
    {
        var url = "/hooks/azure-devops";
        var anon = _f.Client(null);
        HttpStatusCode last = default;
        var refused = 0;
        for (var i = 0; i < 70; i++)
        {
            last = (await anon.PostAsync(url, Payload("unknown-repo", 1))).StatusCode;
            if (last == HttpStatusCode.Unauthorized) refused++;
        }
        Assert.Equal(60, refused);
        Assert.Equal(HttpStatusCode.TooManyRequests, last);

        // Valid hooks from the same address have their own, larger allowance: a busy comment stream does not crowd out PR events.
        var c = _f.Client();
        var accepted = 0;
        for (var i = 0; i < 610; i++)
        {
            last = (await c.PostAsync(url, Payload("unknown-repo", 1))).StatusCode;
            if (last == HttpStatusCode.Accepted) accepted++;
        }
        Assert.Equal(600, accepted);
        Assert.Equal(HttpStatusCode.TooManyRequests, last);
    }

    [Fact]
    public async Task Hook_rejects_malformed_and_oversized_bodies()
    {
        var c = _f.Client();
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync("/hooks/azure-devops", new StringContent("not json"))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync("/hooks/azure-devops", new StringContent("{\"resource\":{}}"))).StatusCode);
        var big = new StringContent("{\"x\":\"" + new string('a', 1_100_000) + "\"}", Encoding.UTF8, "application/json");
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, (await c.PostAsync("/hooks/azure-devops", big)).StatusCode);
    }

    [Fact]
    public async Task Healthz_says_only_ok_and_nothing_else_is_exposed()
    {
        var c = _f.Client(null);
        var h = await c.GetAsync("/healthz");
        Assert.Equal("ok", await h.Content.ReadAsStringAsync());
        Assert.Equal("nosniff", h.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Contains("frame-ancestors 'none'", h.Headers.GetValues("Content-Security-Policy").Single());
        Assert.True(h.Headers.Contains("Strict-Transport-Security"));
        // Stage B adds the web pages (covered in WebPageTests); these must still not exist.
        foreach (var path in new[] { "/dev-signin?role=Admin", "/index.html", "/appsettings.json" })
            Assert.True(HttpStatusCode.NotFound == (await c.GetAsync(path)).StatusCode, path);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await c.GetAsync("/hooks/azure-devops")).StatusCode);
    }
}

public class DevelopmentExposureTests
{
    [Fact]
    public async Task Dev_signin_is_not_mapped_in_production_and_hsts_is_off_in_development()
    {
        await using var prod = await WebFixture.CreateAsync("Production");
        Assert.Equal(HttpStatusCode.NotFound, (await prod.Client(null).GetAsync("/dev-signin?role=Admin")).StatusCode);
        await using var dev = await WebFixture.CreateAsync("Development");
        Assert.False((await dev.Client(null).GetAsync("/healthz")).Headers.Contains("Strict-Transport-Security"));
    }

    [Fact]
    public async Task Startup_fails_with_a_clear_message_when_settings_are_bad_and_never_prints_secrets()
    {
        await using var h = await Harness.CreateAsync(standardRepo: false);
        using var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Production");
            b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["PrScan:DataDirectory"] = Path.Combine(h.Dir, "d2"),
                ["PrScan:Ado:CollectionUrl"] = "http://insecure.example",
                ["PrScan:Ado:Pat"] = "PAT-NEVER-PRINT-ME",
            }));
        });
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        var text = ex.ToString();
        Assert.Contains("PrScan:Ado:CollectionUrl", text);
        Assert.DoesNotContain("PAT-NEVER-PRINT-ME", text);
    }
}
