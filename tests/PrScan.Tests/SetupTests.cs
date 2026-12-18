using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;
using PrScan.Scanning;
using PrScan.Setup;

namespace PrScan.Tests;

/// <summary>A factory over an empty data directory of its own: no Entra, no Azure DevOps, no providers (setup mode).</summary>
public sealed class SetupFixture : IAsyncDisposable
{
    public string Dir { get; } = Path.Combine(Path.GetTempPath(), "prscan-setup-" + Guid.NewGuid().ToString("N"));
    public RecordingRestarter Restarter { get; } = new();
    public WebApplicationFactory<Program> Factory { get; }

    public FakeProbes Probes { get; } = new();
    // A fixture given a directory shares it with another fixture: deleting it on dispose would pull the database away from that one.
    private readonly bool _ownsDir = true;

    public SetupFixture(string? dir = null, string environment = "Production", Dictionary<string, string?>? extra = null, bool realProbes = false)
    {
        if (dir is not null) { Dir = dir; _ownsDir = false; }
        var dataDir = Dir;
        Factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment(environment);
            b.ConfigureAppConfiguration((_, c) =>
            {
                Dictionary<string, string?> cfg = new() { ["PrScan:PublicBaseUrl"] = "https://prscan.test/app", ["PrScan:DataDirectory"] = dataDir };
                if (extra is not null) foreach (var kv in extra) cfg[kv.Key] = kv.Value;
                c.AddInMemoryCollection(cfg);
            });
            b.ConfigureTestServices(s =>
            {
                // The real validators stay in place (nothing is removed): the empty sections must be accepted by them.
                s.RemoveAll<IAppRestarter>();
                s.AddSingleton<IAppRestarter>(Restarter);
                if (!realProbes) { s.RemoveAll<ISetupProbes>(); s.AddSingleton<ISetupProbes>(Probes); } // saving Entra values checks them against Microsoft
            });
        });
        _ = Factory.Server; // starts the host: migrations and the setup code
    }

    public T Get<T>() where T : notnull => Factory.Services.GetRequiredService<T>();

    public Session Anonymous() => new(Factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri("https://localhost/"),
    }));

    public string CodeFile => Path.Combine(Dir, "setup-code.txt");
    public string Code => File.ReadAllText(CodeFile).Trim();

    public async ValueTask DisposeAsync()
    {
        await Factory.DisposeAsync();
        if (_ownsDir) try { Directory.Delete(Dir, true); } catch (IOException) { }
    }
}

public class SetupTests
{
    private const string Secret = "SECRET-never-in-clear-text-123";
    private const string Tenant = "11111111-aaaa-4aaa-8aaa-111111111111", Client = "22222222-bbbb-4bbb-8bbb-222222222222";

    private static List<KeyValuePair<string, string>> EntraForm(string tenant = Tenant, string client = Client, string secret = Secret) =>
        [new("Entra.TenantId", tenant), new("Entra.ClientId", client), new("Entra.ClientSecret", secret)];

    private static async Task<Session> WithCodeAsync(SetupFixture f)
    {
        var s = f.Anonymous();
        var r = await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", f.Code)], "/setup");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        return s;
    }

    [Fact]
    public async Task An_unconfigured_app_starts_in_setup_mode_and_serves_only_setup_and_health()
    {
        await using var f = new SetupFixture();
        Assert.True(f.Get<SetupState>().SetupMode);
        var s = f.Anonymous();
        foreach (var path in new[] { "/", "/signin", "/tokens", "/admin/settings", "/scans/1" })
        {
            var r = await s.GetAsync(path);
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            Assert.Equal("/setup", r.Headers.Location!.OriginalString);
        }
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await s.PostAsync("/hooks/azure-devops", [])).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await s.GetAsync("/hooks/anything")).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await s.PostAsync("/mcp", [])).StatusCode);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await s.GetAsync("/mcp")).StatusCode);
        var health = await s.GetAsync("/healthz");
        Assert.Equal("ok", await health.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/css/site.css")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/setup")).StatusCode);

        // The worker, poller, retention and OSV updater stay idle: the worker never completes a loop.
        await Task.Delay(1500);
        Assert.Null(f.Get<WorkerStatus>().LastLoopAt);
    }

    [Fact]
    public async Task The_setup_code_is_written_and_only_the_right_code_sets_the_claim_cookie()
    {
        await using var f = new SetupFixture();
        Assert.True(File.Exists(f.CodeFile));
        Assert.Matches("^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$", f.Code);

        var s = f.Anonymous();
        var wrong = await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", "AAAAA-BBBBB-CCCCC-DDDDD")], "/setup");
        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        Assert.Contains("not right", await wrong.Content.ReadAsStringAsync());
        Assert.DoesNotContain(s.SetCookieHeaders, h => h.StartsWith("__Host-prscan-setup", StringComparison.Ordinal));
        var audit = await f.Get<AuditStore>().ListAsync();
        Assert.Contains(audit, a => a.Action == "setup-code-failed");
        Assert.DoesNotContain(audit, a => a.Detail.Contains("AAAAA", StringComparison.Ordinal)); // the attempt is never recorded

        // Empty input never matches, and a code with other case, spaces and no dashes is the same code.
        var empty = await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", "")], "/setup");
        Assert.DoesNotContain(s.SetCookieHeaders, h => h.StartsWith("__Host-prscan-setup", StringComparison.Ordinal));
        Assert.Equal(HttpStatusCode.OK, empty.StatusCode);

        var typed = f.Code.ToLowerInvariant().Replace("-", " ");
        var ok = await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", typed)], "/setup");
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        var cookie = s.SetCookieHeaders.Single(h => h.StartsWith("__Host-prscan-setup=", StringComparison.Ordinal));
        foreach (var part in new[] { "secure", "httponly", "samesite=strict", "path=/" })
            Assert.Contains(part, cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", cookie, StringComparison.OrdinalIgnoreCase);
        var page = await (await s.GetAsync("/setup")).Content.ReadAsStringAsync();
        Assert.Contains("https://prscan.test/app/signin-oidc", page); // the redirect URI to register, with the path of PublicBaseUrl
        Assert.Contains("Entra.TenantId", page);
    }

    [Fact]
    public async Task Code_attempts_are_rate_limited_per_address()
    {
        await using var f = new SetupFixture();
        var s = f.Anonymous();
        var token = await s.TokenAsync("/setup");
        HttpStatusCode last = default;
        for (var i = 0; i < 10; i++)
            last = (await s.PostAsync("/setup?handler=Code", [new("code_", "WRONG"), new("__RequestVerificationToken", token)])).StatusCode;
        Assert.Equal(HttpStatusCode.OK, last);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await s.PostAsync("/setup?handler=Code", [new("code_", f.Code), new("__RequestVerificationToken", token)])).StatusCode);
        Assert.DoesNotContain(s.SetCookieHeaders, h => h.StartsWith("__Host-prscan-setup", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_missing_or_empty_code_file_lets_nobody_in()
    {
        await using var f = new SetupFixture();
        File.WriteAllText(f.CodeFile, "");
        var s = f.Anonymous();
        await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", "")], "/setup");
        await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", "  - ")], "/setup");
        File.Delete(f.CodeFile);
        await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", "")], "/setup");
        Assert.DoesNotContain(s.SetCookieHeaders, h => h.StartsWith("__Host-prscan-setup", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_entra_step_without_the_claim_cookie_is_refused_and_writes_nothing()
    {
        await using var f = new SetupFixture();
        var s = f.Anonymous();
        var r = await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(), "/setup");
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.False(File.Exists(Path.Combine(f.Dir, "settings.protected")));
        Assert.Equal(0, f.Restarter.Count);
        // A forged cookie value is refused as well.
        s.Cookies["__Host-prscan-setup"] = "CfDJ8-not-a-real-value";
        Assert.Equal(HttpStatusCode.Forbidden, (await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(), "/setup")).StatusCode);
    }

    [Fact]
    public async Task Saving_entra_writes_an_encrypted_file_audits_key_names_asks_for_a_restart_and_a_new_start_loads_it()
    {
        await using var f = new SetupFixture();
        var s = await WithCodeAsync(f);

        // Bad values are refused with messages that name the setting but never repeat a value.
        var bad = await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(tenant: "not-a-guid-VALUE"), "/setup");
        var badBody = await bad.Content.ReadAsStringAsync();
        var message = System.Text.RegularExpressions.Regex.Match(badBody, "<p class=\"notice error\"[^>]*>(.*?)</p>", System.Text.RegularExpressions.RegexOptions.Singleline).Groups[1].Value;
        Assert.Contains("PrScan:Entra:TenantId", message);
        Assert.DoesNotContain("not-a-guid-VALUE", message); // the form keeps what was typed, the message never repeats it
        var noSecret = await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(secret: ""), "/setup");
        Assert.Contains("PrScan:Entra:ClientSecret", await noSecret.Content.ReadAsStringAsync());
        Assert.Equal(0, f.Restarter.Count);

        var r = await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(), "/setup");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var body = await r.Content.ReadAsStringAsync();
        Assert.Contains("restarting", body);
        Assert.Contains("/signin?returnUrl=", body);
        Assert.DoesNotContain(Secret, body);
        Assert.Equal(1, f.Restarter.Count);

        var file = Path.Combine(f.Dir, "settings.protected");
        var raw = File.ReadAllText(file);
        Assert.DoesNotContain(Secret, raw);
        Assert.DoesNotContain(Tenant, raw);
        Assert.DoesNotContain("PrScan:Entra", raw);

        var audit = (await f.Get<AuditStore>().ListAsync()).Single(a => a.Action == "settings-change");
        Assert.Equal("keys: PrScan:Entra:ClientId, PrScan:Entra:ClientSecret, PrScan:Entra:TenantId", audit.Detail);
        Assert.DoesNotContain(Secret, audit.Detail);
        Assert.DoesNotContain(Tenant, audit.Detail);

        // The same data directory under a new host: sign-in is configured from the file, so it is not in setup mode.
        await using var again = new SetupFixture(f.Dir);
        var x = again.Get<IOptions<PrScanOptions>>().Value.Entra;
        Assert.Equal((Tenant, Client, Secret), (x.TenantId, x.ClientId, x.ClientSecret));
        Assert.False(again.Get<SetupState>().SetupMode);
        var home = await again.Anonymous().GetAsync("/");
        Assert.StartsWith("/signin", home.Headers.Location!.IsAbsoluteUri ? home.Headers.Location.PathAndQuery : home.Headers.Location.OriginalString); // anonymous: sent to sign in, not to /setup
        Assert.Equal(HttpStatusCode.Unauthorized, (await again.Anonymous().PostAsync("/hooks/azure-devops", [])).StatusCode);
        // No Admin yet, so the setup code is still needed and still on disk.
        Assert.True(File.Exists(again.CodeFile));
        Assert.Equal(HttpStatusCode.OK, (await again.Anonymous().GetAsync("/setup")).StatusCode);
    }

    [Fact]
    public async Task A_value_written_by_the_running_app_is_read_back_by_a_fresh_program_style_load()
    {
        await using var f = new SetupFixture();
        var saved = await f.Get<SettingsStore>().SaveAsync(new() { ["PrScan:Entra:TenantId"] = Tenant, ["PrScan:Entra:ClientId"] = Client, ["PrScan:Entra:ClientSecret"] = Secret }, "test");
        Assert.True(saved.Saved);
        Assert.Equal(1, f.Restarter.Count);

        // Same call Program.cs makes, on a brand new configuration with its own Data Protection provider.
        var fresh = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["PrScan:Entra:TenantId"] = "from-appsettings" })
            .AddProtectedSettings(f.Dir).Build();
        Assert.Equal(Tenant, fresh["PrScan:Entra:TenantId"]); // the last source wins
        Assert.Equal(Secret, fresh["PrScan:Entra:ClientSecret"]);

        // And the other way round: written by the static helper, read by the app's own provider.
        var protector = SettingsFile.CreateProvider(f.Dir).CreateProtector(SettingsFile.Purpose);
        SettingsFile.Write(f.Dir, new Dictionary<string, string> { ["PrScan:X"] = "y" }, protector);
        Assert.Equal("y", f.Get<SettingsStore>().Read()["PrScan:X"]);
        Assert.Equal("y", f.Get<IDataProtectionProvider>().CreateProtector(SettingsFile.Purpose) is { } p ? SettingsFile.Read(f.Dir, p)["PrScan:X"] : "");
    }

    [Fact]
    public async Task A_settings_file_that_cannot_be_decrypted_stops_startup_instead_of_falling_back_to_setup_mode()
    {
        await using var f = new SetupFixture();
        File.WriteAllText(Path.Combine(f.Dir, "settings.protected"), "CfDJ8-garbage-that-is-not-protected-data");
        var ex = Assert.ThrowsAny<Exception>(() => _ = new SetupFixture(f.Dir));
        Assert.Contains("settings.protected", ex.ToString());
    }

    [Fact]
    public void The_generated_setup_code_has_four_groups_of_five_base32_characters()
    {
        var codes = Enumerable.Range(0, 50).Select(_ => SetupCode.Generate()).ToList();
        Assert.All(codes, c => Assert.Matches("^[A-Z2-7]{5}(-[A-Z2-7]{5}){3}$", c));
        Assert.Equal(50, codes.Distinct().Count());
        Assert.Equal("ABCDEFGHIJKLMNOPQRST", SetupCode.Normalize(" abcde-fghij klmno-pqrst\n"));
    }

    [Fact]
    public async Task Development_with_dev_signin_is_not_setup_mode_and_writes_no_code()
    {
        await using var f = new SetupFixture(environment: "Development", extra: new() { ["PrScan:DevSignIn"] = "true" });
        Assert.False(f.Get<SetupState>().SetupMode);
        Assert.False(File.Exists(f.CodeFile));
        var r = await f.Anonymous().GetAsync("/signin");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    [Fact]
    public async Task The_wizard_pages_are_for_admins_only_and_never_render_a_stored_secret()
    {
        await using var f = await PagesFixture.CreateAsync();
        foreach (var path in new[] { "/setup/ai", "/setup/ado", "/setup/done", "/admin/settings", "/admin/users" })
        {
            Assert.Equal(HttpStatusCode.Redirect, (await f.Anonymous().GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await f.As(PrScan.Auth.Roles.Reviewer).GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await f.AsNamed("admin.pages@example.test", PrScan.Auth.Roles.Admin).GetAsync(path)).StatusCode);
        }
        var page = (await f.AsNamed("admin.pages@example.test", PrScan.Auth.Roles.Admin).GetBodyAsync("/admin/settings")).Body;
        Assert.DoesNotContain(FakeOidc.ClientSecret, page);
        Assert.DoesNotContain(Harness.Pat, page);
        Assert.DoesNotContain("hook-password-123456", page);
        Assert.Contains(FakeOidc.TenantId, page);
        Assert.Contains("stored; leave empty to keep it", page);
    }

    [Fact]
    public async Task Setup_mode_with_an_Admin_already_in_the_table_is_not_over_the_code_holder_can_get_back_in()
    {
        // Entra values were removed (or settings.protected deleted) on an install that already has people: "/" sends everyone to /setup, so /setup must answer.
        var dir = Path.Combine(Path.GetTempPath(), "prscan-setup-" + Guid.NewGuid().ToString("N"));
        await using var cleanup = new DeleteOnDispose(dir); // disposed last, after both fixtures
        await using (var seed = new SetupFixture(dir))
            await seed.Get<UserStore>().SeedAsync("old-admin", "old@example.test", "Admin");
        await using var f = new SetupFixture(dir);
        Assert.NotNull(await f.Get<UserStore>().GetAsync("old-admin")); // the premise of this test: the Admin row survived
        Assert.True(f.Get<SetupState>().SetupMode);
        Assert.True(File.Exists(f.CodeFile));
        var s = f.Anonymous();
        Assert.Equal(HttpStatusCode.Redirect, (await s.GetAsync("/")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/setup")).StatusCode); // no loop back to "/"
        var ok = await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", f.Code)], "/setup");
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        Assert.Equal("/setup", ok.Headers.Location!.IsAbsoluteUri ? ok.Headers.Location.AbsolutePath : ok.Headers.Location.OriginalString);
        var saved = await s.PostWithTokenAsync("/setup?handler=Entra", EntraForm(), "/setup");
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.Contains("restarting", await saved.Content.ReadAsStringAsync());
        Assert.Equal(1, f.Restarter.Count);
    }

    [Fact]
    public async Task The_real_probes_are_registered_and_refuse_bad_input_without_a_request()
    {
        await using var f = new SetupFixture(realProbes: true);
        var probes = f.Get<ISetupProbes>();
        Assert.IsType<PrScan.Setup.Probes.SetupProbes>(probes);
        var r = await probes.TestAdoAsync("http://ado.example/tfs/C", "pat", CancellationToken.None);
        Assert.False(r.Ok);
    }

    [Fact]
    public async Task The_test_connection_buttons_call_the_probes_and_fill_the_model_list()
    {
        await using var f = await PagesFixture.CreateAsync(extraConfig: new() { ["PrScan:Providers:local:ApiKey"] = "stored-llm-key" });
        var admin = f.AsNamed("admin.probe@example.test", PrScan.Auth.Roles.Admin);
        f.Probes.Provider = new ProbeResult(true, "Connected.", ["alpha-1", "beta-2"]);
        f.Probes.Ado = new ProbeResult(true, "Bot is prscan-bot.", ["repo-one", "repo-two"]);

        // The row names the provider "local", which has a configured key: a blank key field is filled in for the probe, for its own address only.
        var body = await (await admin.PostWithTokenAsync("/admin/settings?handler=TestProvider", [new("index", "0"), new("Ai.Providers[0].Name", "local"), new("Ai.Providers[0].Type", "OpenAI"),
            new("Ai.Providers[0].BaseUrl", f.H.Llm.BaseUrl), new("Ai.Providers[0].Model", "m")], "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("Connected.", body);
        Assert.Contains("<option value=\"beta-2\"", body);
        Assert.Equal("OpenAI", f.Probes.LastProvider!.Type);
        Assert.Equal("stored-llm-key", f.Probes.LastProvider.ApiKey);
        Assert.DoesNotContain("stored-llm-key", body);
        await admin.PostWithTokenAsync("/admin/settings?handler=TestProvider", [new("index", "0"), new("Ai.Providers[0].Name", "local"), new("Ai.Providers[0].Type", "OpenAI"),
            new("Ai.Providers[0].BaseUrl", "https://llm.example/v1"), new("Ai.Providers[0].Model", "m")], "/admin/settings");
        Assert.Equal("", f.Probes.LastProvider.ApiKey); // another address: the stored key is not sent there
        Assert.Equal("https://llm.example/v1", f.Probes.LastProvider.BaseUrl);
        Assert.Equal(0, f.Restarter.Count); // testing saves nothing

        var ado = await (await admin.PostWithTokenAsync("/admin/settings?handler=TestAdo", [new("Ado.CollectionUrl", f.H.Ado.Url)], "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("Bot is prscan-bot.", ado);
        Assert.Contains("repo-two", ado);
        Assert.Equal(Harness.Pat, f.Probes.LastPat); // blank PAT field and the stored address: the stored token is used for the probe, never rendered
        Assert.DoesNotContain(Harness.Pat, ado);
        await admin.PostWithTokenAsync("/admin/settings?handler=TestAdo", [new("Ado.CollectionUrl", "https://elsewhere.example/tfs/C")], "/admin/settings");
        Assert.Equal("", f.Probes.LastPat); // another address: the stored token never goes there

        f.Probes.Provider = new ProbeResult(false, "401 from the provider.", []);
        Assert.Contains("401 from the provider.", await (await admin.PostWithTokenAsync("/setup/ai?handler=TestProvider", [new("index", "0"), new("Ai.Providers[0].Name", "x"), new("Ai.Providers[0].Type", "Foundry"),
            new("Ai.Providers[0].ModelNames", "a, b")], "/setup/ai")).Content.ReadAsStringAsync());
        Assert.Equal("a, b", f.Probes.LastProvider!.Model); // Foundry: the entered names go to the probe
    }
}

public sealed class FakeProbes : ISetupProbes
{
    public ProbeResult Provider { get; set; } = new(false, "Test connection is not available yet.", []);
    public ProbeResult Ado { get; set; } = new(false, "Test connection is not available yet.", []);
    public ProviderOptions? LastProvider;
    public string? LastPat;
    public ProbeResult Entra { get; set; } = new(true, "Microsoft accepted the tenant, client ID and secret.", []);
    public (string Tenant, string Client, string Secret)? LastEntra;
    public int EntraCalls;

    public Task<ProbeResult> TestProviderAsync(ProviderOptions o, CancellationToken ct) { LastProvider = o; return Task.FromResult(Provider); }
    public Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct) { LastPat = pat; return Task.FromResult(Ado); }
    public Task<ProbeResult> TestEntraAsync(string tenantId, string clientId, string clientSecret, CancellationToken ct)
    {
        EntraCalls++;
        LastEntra = (tenantId, clientId, clientSecret);
        return Task.FromResult(Entra);
    }
}

internal sealed class DeleteOnDispose(string dir) : IAsyncDisposable
{
    public ValueTask DisposeAsync()
    {
        try { Directory.Delete(dir, true); } catch (IOException) { }
        return ValueTask.CompletedTask;
    }
}
