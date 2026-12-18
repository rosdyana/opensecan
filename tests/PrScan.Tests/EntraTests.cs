using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using PrScan.Data;
using PrScan.Setup;
using PrScan.Setup.Probes;

namespace PrScan.Tests;

public sealed class EntraProbeTests
{
    private const string Tenant = "11111111-aaaa-4aaa-8aaa-111111111111", Client = "22222222-bbbb-4bbb-8bbb-222222222222";
    private const string Secret = "SECRET-entra-value-987";

    private sealed class Script(Func<HttpContext, string, Task> handler) : LoopbackServer
    {
        public static Task<Script> Start(Func<HttpContext, string, Task> h) => new Script(h).StartAsync<Script>();
        protected override Task HandleAsync(HttpContext ctx, string body) => handler(ctx, body);
        public Task Reply(HttpContext ctx, object o, int status = 200) => Json(ctx, o, status);
    }

    private static Task<Script> Microsoft(int discoveryStatus, int tokenStatus, object? tokenBody) => Script.Start(async (ctx, _) =>
    {
        if (ctx.Request.Path.Value!.EndsWith("/.well-known/openid-configuration"))
        {
            ctx.Response.StatusCode = discoveryStatus;
            await ctx.Response.WriteAsync("""{"issuer":"x","note":"BODY-MARKER"}""");
            return;
        }
        ctx.Response.StatusCode = tokenStatus;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(JsonSerializer.Serialize(tokenBody ?? new { access_token = "t" }));
    });

    private static void Clean(ProbeResult r)
    {
        Assert.DoesNotContain(Secret, r.Message);
        Assert.DoesNotContain("BODY-MARKER", r.Message);
        Assert.DoesNotContain("long description", r.Message);
    }

    private static Task<ProbeResult> Run(Script s, string secret = Secret) => new EntraProbe(s.Url).TestAsync(Tenant, Client, secret, default);

    [Theory]
    [InlineData(400)] [InlineData(404)]
    public async Task An_unknown_tenant_is_reported_and_the_secret_is_never_sent(int status)
    {
        await using var s = await Microsoft(status, 200, null);
        var r = await Run(s);
        Assert.False(r.Ok);
        Assert.False(r.Unreachable);
        Assert.Contains("tenant ID was not found", r.Message);
        Assert.Single(s.Snapshot()); // stops at the discovery request
        Assert.DoesNotContain(s.Snapshot(), q => q.Body.Contains(Secret));
        Clean(r);
    }

    [Fact]
    public async Task A_good_secret_is_accepted_with_a_client_credentials_request()
    {
        await using var s = await Microsoft(200, 200, null);
        var r = await Run(s);
        Assert.True(r.Ok, r.Message);
        var reqs = s.Snapshot();
        Assert.Equal($"/{Tenant}/v2.0/.well-known/openid-configuration", reqs[0].Path);
        Assert.Equal("POST", reqs[1].Method);
        Assert.Equal($"/{Tenant}/oauth2/v2.0/token", reqs[1].Path);
        var form = System.Web.HttpUtility.ParseQueryString(reqs[1].Body);
        Assert.Equal("client_credentials", form["grant_type"]);
        Assert.Equal(Client, form["client_id"]);
        Assert.Equal(Secret, form["client_secret"]);
        Assert.Equal("https://graph.microsoft.com/.default", form["scope"]);
        Clean(r);
    }

    [Theory]
    [InlineData(7000215, "The client secret is wrong")]
    [InlineData(700016, "No app with this Client ID in this tenant")]
    [InlineData(7000222, "The client secret has expired")]
    public async Task Known_AADSTS_codes_have_short_messages_and_the_description_is_not_shown(int code, string expected)
    {
        await using var s = await Microsoft(200, 401, new { error = "invalid_client", error_codes = new[] { code },
            error_description = $"AADSTS{code}: long description with {Secret}" });
        var r = await Run(s);
        Assert.False(r.Ok);
        Assert.False(r.Unreachable);
        Assert.Contains(expected, r.Message);
        Clean(r);
    }

    [Fact]
    public async Task Other_invalid_client_answers_are_a_generic_refusal()
    {
        await using var s = await Microsoft(200, 401, new { error = "invalid_client", error_codes = new[] { 70000 }, error_description = "long description" });
        var r = await Run(s);
        Assert.False(r.Ok);
        Assert.Contains("Client ID or secret was refused", r.Message);
        Clean(r);
    }

    [Fact]
    public async Task A_server_that_cannot_reach_Microsoft_gets_a_network_message_and_the_unreachable_flag()
    {
        string url;
        await using (var gone = await Microsoft(200, 200, null)) url = gone.Url; // stopped: nothing listens at this port any more
        var r = await new EntraProbe(url).TestAsync(Tenant, Client, Secret, default);
        Assert.False(r.Ok);
        Assert.True(r.Unreachable);
        // The exact cause depends on timing (refused, or reset when another test reuses the port), so only the advice is pinned.
        Assert.Contains("must be able to reach", r.Message);
        Clean(r);
    }

    [Fact]
    public async Task A_redirect_is_not_followed_and_counts_as_unreachable()
    {
        await using var s = await Script.Start((ctx, _) => { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = "http://127.0.0.1:1/x"; return Task.CompletedTask; });
        var r = await Run(s);
        Assert.False(r.Ok);
        Assert.True(r.Unreachable);
        Assert.Single(s.Snapshot());
    }

    [Fact]
    public async Task Missing_input_is_refused_without_a_request()
    {
        await using var s = await Microsoft(200, 200, null);
        Assert.False((await Run(s, secret: "")).Ok);
        Assert.False((await new EntraProbe(s.Url).TestAsync("../evil?x=", Client, Secret, default)).Ok);
        Assert.False((await new EntraProbe(s.Url).TestAsync(Tenant, "", Secret, default)).Ok);
        Assert.Empty(s.Snapshot());
    }
}

public sealed class EntraFormTests
{
    private const string OtherClient = "33333333-cccc-4ccc-8ccc-333333333333";
    private const string NewSecret = "brand-new-secret-value";

    private static List<KeyValuePair<string, string>> Form(string client, string secret, bool anyway = false)
    {
        List<KeyValuePair<string, string>> l = [new("Entra.TenantId", FakeOidc.TenantId), new("Entra.ClientId", client), new("Entra.ClientSecret", secret)];
        if (anyway) l.Add(new("Entra.SaveAnyway", "true"));
        return l;
    }

    [Fact]
    public async Task The_test_button_checks_without_saving_and_reuses_the_stored_secret_only_for_the_same_tenant_and_client()
    {
        await using var f = await PagesFixture.CreateAsync();
        var admin = f.AsNamed("admin.entra@example.test", PrScan.Auth.Roles.Admin);
        f.Probes.Entra = new ProbeResult(false, "The client secret is wrong.", []);

        var body = await (await admin.PostWithTokenAsync("/admin/settings?handler=TestEntra", Form(FakeOidc.ClientId, ""), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("The client secret is wrong.", body);
        Assert.Equal((FakeOidc.TenantId, FakeOidc.ClientId, FakeOidc.ClientSecret), f.Probes.LastEntra); // same ids: the stored secret is used
        Assert.DoesNotContain(FakeOidc.ClientSecret, body);

        await admin.PostWithTokenAsync("/admin/settings?handler=TestEntra", Form(OtherClient, ""), "/admin/settings");
        Assert.Equal("", f.Probes.LastEntra!.Value.Secret); // another client ID: the stored secret is not reused
        await admin.PostWithTokenAsync("/admin/settings?handler=TestEntra", Form(OtherClient, NewSecret), "/admin/settings");
        Assert.Equal(NewSecret, f.Probes.LastEntra.Value.Secret);
        Assert.Equal(0, f.Restarter.Count); // testing saves nothing
    }

    [Fact]
    public async Task A_rejected_check_blocks_the_save_and_never_offers_save_anyway()
    {
        await using var f = await PagesFixture.CreateAsync();
        var admin = f.AsNamed("admin.entra2@example.test", PrScan.Auth.Roles.Admin);
        f.Probes.Entra = new ProbeResult(false, "No app with this Client ID in this tenant.", [], Unreachable: false);
        foreach (var anyway in new[] { false, true }) // forging the checkbox does not help
        {
            var body = await (await admin.PostWithTokenAsync("/admin/settings?handler=Entra", Form(OtherClient, NewSecret, anyway), "/admin/settings")).Content.ReadAsStringAsync();
            Assert.Contains("No app with this Client ID in this tenant.", body);
            Assert.DoesNotContain("name=\"Entra.SaveAnyway\"", body);
            Assert.DoesNotContain(NewSecret, body);
            Assert.Equal(0, f.Restarter.Count);
        }
    }

    [Fact]
    public async Task A_network_failure_offers_save_anyway_and_only_the_checkbox_saves()
    {
        await using var f = await PagesFixture.CreateAsync();
        var admin = f.AsNamed("admin.entra3@example.test", PrScan.Auth.Roles.Admin);
        f.Probes.Entra = new ProbeResult(false, "The test failed: the request timed out. This server must be able to reach login.microsoftonline.com.", [], Unreachable: true);

        var body = await (await admin.PostWithTokenAsync("/admin/settings?handler=Entra", Form(OtherClient, NewSecret), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("must be able to reach", body);
        Assert.Contains("name=\"Entra.SaveAnyway\"", body);
        Assert.Contains("Save anyway (Microsoft cannot be reached from this server)", body);
        Assert.Equal(0, f.Restarter.Count);

        var saved = await (await admin.PostWithTokenAsync("/admin/settings?handler=Entra", Form(OtherClient, NewSecret, anyway: true), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("Saved.", saved);
        Assert.Equal(1, f.Restarter.Count);
    }

    [Fact]
    public async Task A_passing_check_saves_and_a_changed_tenant_without_a_new_secret_is_refused()
    {
        await using var f = await PagesFixture.CreateAsync();
        var admin = f.AsNamed("admin.entra4@example.test", PrScan.Auth.Roles.Admin);
        var refused = await (await admin.PostWithTokenAsync("/admin/settings?handler=Entra", Form(OtherClient, ""), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("type the secret again", refused);
        Assert.Equal(0, f.Probes.EntraCalls);
        Assert.Equal(0, f.Restarter.Count);

        var ok = await (await admin.PostWithTokenAsync("/admin/settings?handler=Entra", Form(OtherClient, NewSecret), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("Saved.", ok);
        Assert.Equal((FakeOidc.TenantId, OtherClient, NewSecret), f.Probes.LastEntra);
        Assert.Equal(1, f.Restarter.Count);
    }

    [Fact]
    public async Task The_setup_step_has_the_same_test_and_save_rules()
    {
        await using var f = new SetupFixture();
        var s = f.Anonymous();
        Assert.Equal(HttpStatusCode.Redirect, (await s.PostWithTokenAsync("/setup?handler=Code", [new("code_", f.Code)], "/setup")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await f.Anonymous().PostWithTokenAsync("/setup?handler=TestEntra", Form(FakeOidc.ClientId, NewSecret), "/setup")).StatusCode);

        f.Probes.Entra = new ProbeResult(false, "This tenant ID was not found.", []);
        var test = await (await s.PostWithTokenAsync("/setup?handler=TestEntra", Form(FakeOidc.ClientId, NewSecret), "/setup")).Content.ReadAsStringAsync();
        Assert.Contains("This tenant ID was not found.", test);
        Assert.Equal(0, f.Restarter.Count);
        var blocked = await (await s.PostWithTokenAsync("/setup?handler=Entra", Form(FakeOidc.ClientId, NewSecret, anyway: true), "/setup")).Content.ReadAsStringAsync();
        Assert.Contains("This tenant ID was not found.", blocked);
        Assert.DoesNotContain("name=\"Entra.SaveAnyway\"", blocked);
        Assert.Equal(0, f.Restarter.Count);

        f.Probes.Entra = new ProbeResult(false, "The test failed: connection refused. This server must be able to reach login.microsoftonline.com.", [], Unreachable: true);
        var offer = await (await s.PostWithTokenAsync("/setup?handler=Entra", Form(FakeOidc.ClientId, NewSecret), "/setup")).Content.ReadAsStringAsync();
        Assert.Contains("name=\"Entra.SaveAnyway\"", offer);
        Assert.Equal(0, f.Restarter.Count);
        var saved = await (await s.PostWithTokenAsync("/setup?handler=Entra", Form(FakeOidc.ClientId, NewSecret, anyway: true), "/setup")).Content.ReadAsStringAsync();
        Assert.Contains("restarting", saved);
        Assert.Equal(1, f.Restarter.Count);
    }

    [Fact]
    public async Task A_sign_in_that_cannot_load_the_Microsoft_configuration_redirects_to_a_clear_page_instead_of_a_500()
    {
        await using var f = await PagesFixture.CreateAsync();
        await f.Oidc.DisposeAsync(); // the configuration document now lives at a loopback port nobody listens on
        var s = f.Anonymous();
        var r = await s.GetAsync("/signin");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var loc = r.Headers.Location!.IsAbsoluteUri ? r.Headers.Location.PathAndQuery : r.Headers.Location.OriginalString;
        Assert.Equal("/auth-error?reason=config", loc);

        var page = await s.GetAsync(loc);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var body = await page.Content.ReadAsStringAsync();
        Assert.Contains("Sign-in is not working: PrScan could not reach Microsoft or the Entra settings are wrong.", body);
        Assert.Contains("open /setup on the server with the setup code", body);
        Assert.DoesNotContain("IDX", body);
        Assert.DoesNotContain(f.Oidc.Url, body);
        var audit = await f.Get<AuditStore>().ListAsync(1000);
        Assert.Contains(audit, a => a.Action == "signin-failed" && a.Detail == "entra-config");

        // The other failures keep the generic text.
        var generic = await (await s.GetAsync("/auth-error")).Content.ReadAsStringAsync();
        Assert.Contains("Microsoft sign-in did not complete", generic);
        Assert.DoesNotContain("Sign-in is not working", generic);
    }

    [Fact]
    public async Task The_AI_form_shows_each_type_s_own_fields_and_Foundry_reads_the_names_field()
    {
        await using var f = await PagesFixture.CreateAsync();
        var admin = f.AsNamed("admin.ai@example.test", PrScan.Auth.Roles.Admin);
        var page = await (await admin.GetAsync("/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("class=\"only-foundry\"", page);
        Assert.Contains("class=\"only-openai\"", page);
        var css = await (await admin.GetAsync("/css/site.css")).Content.ReadAsStringAsync();
        Assert.Contains(".only-openai { display: none; }", css);
        Assert.Contains(".only-foundry { display: none; }", css);

        // Foundry: the hidden single-model box may still post an old value; the names field wins.
        var r = await admin.PostWithTokenAsync("/admin/settings?handler=Ai", [new("Ai.DefaultProvider", "fo"), new("Ai.Providers[0].Name", "fo"), new("Ai.Providers[0].Type", "Foundry"),
            new("Ai.Providers[0].Resource", "my-res"), new("Ai.Providers[0].ApiKey", "k-123"), new("Ai.Providers[0].Model", "old-model"),
            new("Ai.Providers[0].ModelNames", "gpt-x, gpt-y")], "/admin/settings");
        Assert.Contains("Saved.", await r.Content.ReadAsStringAsync());
        Assert.Equal("gpt-x", f.Get<SettingsStore>().Read()["PrScan:Providers:fo:Model"]);
    }
}
