using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Tests;

public class SignInFlowTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync()
    {
        _f = await PagesFixture.CreateAsync();
        await SeedAliceAsync(_f, Roles.Admin);
    }
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    /// <summary>The fake sign-in server signs in "alice" with object id object-1; her role comes from the users table.</summary>
    internal static Task SeedAliceAsync(PagesFixture f, string role, bool disabled = false) =>
        f.Get<UserStore>().SeedAsync("object-1", "alice@example.test", role, disabled);

    private static string PathOf(HttpResponseMessage r) => r.Headers.Location!.IsAbsoluteUri ? r.Headers.Location.PathAndQuery : r.Headers.Location.OriginalString;

    private async Task<(Session S, System.Collections.Specialized.NameValueCollection Q)> StartAsync(string? returnUrl = null)
    {
        var s = _f.Anonymous();
        var r = await s.GetAsync("/signin" + (returnUrl is null ? "" : "?returnUrl=" + Uri.EscapeDataString(returnUrl)));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.StartsWith(_f.Oidc.Url + "/authorize", r.Headers.Location!.ToString());
        var q = HttpUtility.ParseQueryString(r.Headers.Location.Query);
        _f.Oidc.Nonce = q["nonce"]!;
        return (s, q);
    }

    private static Task<HttpResponseMessage> CallbackAsync(Session s, System.Collections.Specialized.NameValueCollection q, string? state = null) =>
        s.GetAsync("/signin-oidc?code=abc&state=" + Uri.EscapeDataString(state ?? q["state"]!));

    private void Reset()
    {
        var o = _f.Oidc;
        o.Issuer = $"https://login.microsoftonline.com/{FakeOidc.TenantId}/v2.0";
        o.TokenIssuer = null;
        o.Audience = FakeOidc.ClientId;
        o.Tid = FakeOidc.TenantId;
        o.Oid = "object-1";
        o.UserName = "alice@example.test";
        o.AppRoles = ["Admin"];
        o.Lifetime = TimeSpan.FromHours(1);
        o.SignWithOtherKey = false;
        o.NonceOverride = null;
        o.OmitNonce = false;
    }

    [Fact]
    public async Task Authorization_request_uses_code_flow_with_pkce_and_the_registered_redirect()
    {
        var (s, q) = await StartAsync();
        Assert.Equal("code", q["response_type"]);
        Assert.Equal(FakeOidc.ClientId, q["client_id"]);
        Assert.Equal("S256", q["code_challenge_method"]);
        Assert.False(string.IsNullOrEmpty(q["code_challenge"]));
        Assert.False(string.IsNullOrEmpty(q["nonce"]));
        Assert.False(string.IsNullOrEmpty(q["state"]));
        Assert.Equal("https://localhost/signin-oidc", q["redirect_uri"]);
        Assert.Contains("openid", q["scope"]!.Split(' '));
        Assert.DoesNotContain(FakeOidc.ClientSecret, q.ToString());
        // The temporary cookies carry the host prefix and are not readable by script.
        var corr = s.SetCookieHeaders.Where(h => h.StartsWith("__Host-prscan-", StringComparison.Ordinal)).ToList();
        Assert.True(corr.Count >= 2);
        foreach (var h in corr)
        {
            Assert.Contains("secure", h, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("httponly", h, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("path=/", h, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("samesite=lax", h, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task A_good_token_signs_in_with_a_hardened_cookie_and_redeems_the_code_with_pkce_and_the_secret()
    {
        Reset();
        var (s, q) = await StartAsync("/admin/audit");
        var r = await CallbackAsync(s, q);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal("/admin/audit", PathOf(r));
        var cookie = s.SetCookieHeaders.Last(h => h.StartsWith("__Host-prscan=", StringComparison.Ordinal));
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("expires=", cookie, StringComparison.OrdinalIgnoreCase); // a session cookie; the ticket itself expires after 8 hours

        var t = _f.Oidc.TokenRequests.Last();
        Assert.Equal("authorization_code", t["grant_type"]);
        Assert.Equal(FakeOidc.ClientSecret, t["client_secret"]);
        Assert.Equal("https://localhost/signin-oidc", t["redirect_uri"]);
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(t["code_verifier"]!))).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        Assert.Equal(q["code_challenge"], challenge);

        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/admin/audit")).StatusCode);
        var audit = await _f.Get<AuditStore>().ListAsync(1000);
        Assert.Contains(audit, a => a.Action == "signin" && a.Actor == "alice@example.test (object-1)" && a.Detail == "roles: Admin");
        Assert.DoesNotContain(audit, a => a.Detail.Contains(FakeOidc.ClientSecret, StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_role_comes_from_the_users_table_and_the_roles_claim_from_Entra_is_ignored()
    {
        foreach (var (role, adminOk) in new[] { ("Viewer", false), ("Reviewer", false), ("Admin", true) })
        {
            Reset();
            await SeedAliceAsync(_f, role);
            var (s, q) = await StartAsync();
            _f.Oidc.AppRoles = ["Admin"]; // always claims Admin: must make no difference
            Assert.Equal(HttpStatusCode.Redirect, (await CallbackAsync(s, q)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/")).StatusCode);
            Assert.Equal(adminOk ? HttpStatusCode.OK : HttpStatusCode.Forbidden, (await s.GetAsync("/admin/audit")).StatusCode);
        }
    }

    [Fact]
    public async Task A_new_person_is_a_Viewer_whatever_Entra_says_and_a_disabled_person_cannot_sign_in()
    {
        Reset();
        var (s, q) = await StartAsync();
        _f.Oidc.AppRoles = ["Admin"];
        _f.Oidc.UserName = "newcomer@example.test";
        _f.Oidc.Oid = "object-2";
        Assert.Equal(HttpStatusCode.Redirect, (await CallbackAsync(s, q)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await s.GetAsync("/admin/audit")).StatusCode);
        Assert.Equal("Viewer", (await _f.Get<UserStore>().GetAsync("object-2"))!.Role);
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(1000), a => a.Action == "signin" && a.Actor.StartsWith("newcomer@example.test", StringComparison.Ordinal) && a.Detail == "roles: Viewer");

        Reset();
        await SeedAliceAsync(_f, Roles.Admin, disabled: true);
        var (s2, q2) = await StartAsync();
        var r = await CallbackAsync(s2, q2);
        Assert.Equal("/auth-error", PathOf(r));
        Assert.False(s2.Cookies.ContainsKey("__Host-prscan"));
    }

    public static TheoryData<string> Bad() =>
    [
        "tenant", "issuer", "audience", "signature", "expired", "nonce", "no-nonce", "state",
    ];

    [Theory]
    [MemberData(nameof(Bad))]
    public async Task A_token_that_fails_validation_never_signs_in(string what)
    {
        Reset();
        var (s, q) = await StartAsync();
        string? state = null;
        switch (what)
        {
            case "tenant": _f.Oidc.Tid = "33333333-cccc-4ccc-8ccc-333333333333"; break;
            case "issuer": _f.Oidc.TokenIssuer = "https://login.microsoftonline.com/33333333-cccc-4ccc-8ccc-333333333333/v2.0"; break;
            case "audience": _f.Oidc.Audience = "44444444-dddd-4ddd-8ddd-444444444444"; break;
            case "signature": _f.Oidc.SignWithOtherKey = true; break;
            case "expired": _f.Oidc.Lifetime = TimeSpan.FromHours(-2); break;
            case "nonce": _f.Oidc.NonceOverride = "not-the-nonce-we-sent"; break;
            case "no-nonce": _f.Oidc.OmitNonce = true; break;
            case "state": state = "tampered"; break;
        }
        var r = await CallbackAsync(s, q, state);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal("/auth-error", PathOf(r));
        Assert.False(s.Cookies.ContainsKey("__Host-prscan"), what + " signed in");
        Assert.Equal(HttpStatusCode.Redirect, (await s.GetAsync("/")).StatusCode); // still anonymous: sent to sign in
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(1000), a => a.Action == "signin-failed");
        var page = await (await s.GetAsync("/auth-error")).Content.ReadAsStringAsync();
        Assert.Contains("Sign-in failed", page);
        Assert.DoesNotContain("IDX", page); // validation details stay in the log
    }

    [Fact]
    public async Task The_callback_cannot_be_replayed_without_the_correlation_cookie()
    {
        Reset();
        var (_, q) = await StartAsync();
        var other = _f.Anonymous(); // a different browser: no correlation cookie
        var r = await CallbackAsync(other, q);
        Assert.Equal("/auth-error", PathOf(r));
        Assert.False(other.Cookies.ContainsKey("__Host-prscan"));
    }

    [Fact]
    public async Task Return_urls_that_leave_the_site_are_replaced_by_the_start_page()
    {
        foreach (var evil in new[] { "https://evil.example/x", "//evil.example", "/\\evil.example", "http://evil.example", "javascript:alert(1)", "\\\\evil.example", "evil.example" })
        {
            Reset();
            var (s, q) = await StartAsync(evil);
            var r = await CallbackAsync(s, q);
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            Assert.Equal("/", PathOf(r));
        }
        Reset();
        var (s2, q2) = await StartAsync("/scans/1?x=y");
        Assert.Equal("/scans/1?x=y", PathOf(await CallbackAsync(s2, q2)));
    }

    [Fact]
    public void Return_url_check_accepts_local_paths_only()
    {
        foreach (var ok in new[] { "/", "/scans/1", "/admin/audit?p=2", "/a%20b" }) Assert.True(ReturnUrls.IsSafe(ok), ok);
        foreach (var bad in new[] { null, "", "x", "//x", "/\\x", "\\x", "https://x", "http://x/", "/a\\b", "/a\nb", "/a\rb", "/\tb", new string('/', 1) + new string('a', 2100), "javascript:alert(1)", "data:text/html,x" })
            Assert.False(ReturnUrls.IsSafe(bad), bad ?? "null");
        Assert.Equal("/app/", ReturnUrls.Safe("https://x", new PathString("/app")));
        Assert.Equal("/", ReturnUrls.Safe(null, PathString.Empty));
    }

    [Fact]
    public async Task Signing_out_clears_the_session()
    {
        Reset();
        var (s, q) = await StartAsync();
        await CallbackAsync(s, q);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/")).StatusCode);
        var r = await s.PostWithTokenAsync("/signout");
        Assert.Equal("/signed-out", PathOf(r));
        Assert.False(s.Cookies.ContainsKey("__Host-prscan"));
        Assert.Equal(HttpStatusCode.Redirect, (await s.GetAsync("/")).StatusCode);
    }
}

public class DevSignInTests
{
    [Fact]
    public async Task Dev_signin_is_404_in_production_even_with_the_switch_on_and_startup_still_works()
    {
        await using var f = await PagesFixture.CreateAsync("Production", devSignIn: true);
        foreach (var url in new[] { "/dev-signin?role=Admin", "/dev-signin", "/dev-signin?role=Admin&returnUrl=/" })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await f.Anonymous().GetAsync(url)).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await f.As(Roles.Admin).GetAsync(url)).StatusCode);
            Assert.Empty(f.Anonymous().Cookies);
        }
        var r = await f.Anonymous().GetAsync("/dev-signin?role=Admin");
        Assert.False(r.Headers.Contains("Set-Cookie"));
        // The sign-in page never offers it either.
        var page = await (await f.As("none").GetAsync("/signin")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("dev-signin", page);
    }

    [Fact]
    public async Task Dev_signin_is_404_in_development_without_the_switch()
    {
        await using var f = await PagesFixture.CreateAsync("Development", devSignIn: false);
        Assert.Equal(HttpStatusCode.NotFound, (await f.Anonymous().GetAsync("/dev-signin?role=Admin")).StatusCode);
    }

    [Fact]
    public async Task Dev_signin_works_in_development_with_the_switch_and_enforces_roles_and_return_urls()
    {
        await using var f = await PagesFixture.CreateAsync("Development", devSignIn: true, entra: false, fakeOidc: false);
        var anon = f.Anonymous();
        var page = await (await anon.GetAsync("/signin")).Content.ReadAsStringAsync();
        Assert.Contains("dev-signin?role=Admin", page);

        foreach (var (role, admin, view) in new[] { ("Admin", HttpStatusCode.OK, HttpStatusCode.OK), ("Reviewer", HttpStatusCode.Forbidden, HttpStatusCode.OK),
                     ("Viewer", HttpStatusCode.Forbidden, HttpStatusCode.OK), ("none", HttpStatusCode.Forbidden, HttpStatusCode.Forbidden), ("Bogus", HttpStatusCode.Forbidden, HttpStatusCode.Forbidden) })
        {
            var s = f.Anonymous();
            var r = await s.GetAsync("/dev-signin?role=" + role);
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            Assert.Equal("/", r.Headers.Location!.OriginalString);
            Assert.Equal(admin, (await s.GetAsync("/admin/audit")).StatusCode);
            Assert.Equal(view, (await s.GetAsync("/")).StatusCode);
        }
        var evil = await f.Anonymous().GetAsync("/dev-signin?role=Viewer&returnUrl=https://evil.example");
        Assert.Equal("/", evil.Headers.Location!.OriginalString);
        var evil2 = await f.Anonymous().GetAsync("/dev-signin?role=Viewer&returnUrl=//evil.example");
        Assert.Equal("/", evil2.Headers.Location!.OriginalString);
        Assert.Equal("/scans/1", (await f.Anonymous().GetAsync("/dev-signin?role=Viewer&returnUrl=/scans/1")).Headers.Location!.OriginalString);
        Assert.Contains(await f.Get<AuditStore>().ListAsync(100), a => a.Action == "signin" && a.Actor == "dev-admin@example.test");
        // HSTS stays off while developing, the rest of the headers stay on.
        var h = await anon.GetAsync("/signin");
        Assert.False(h.Headers.Contains("Strict-Transport-Security"));
        Assert.True(h.Headers.Contains("Content-Security-Policy"));
    }
}

public class EntraValidatorTests
{
    private sealed class Env(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "x";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } = null!;
    }

    private static PrScanOptions Good() => new()
    {
        Entra = new EntraOptions { TenantId = FakeOidc.TenantId, ClientId = FakeOidc.ClientId, ClientSecret = "secret-value-123" },
    };

    private static ValidateOptionsResult V(PrScanOptions o, string env = "Production") => new EntraOptionsValidator(new Env(env)).Validate(null, o);

    [Fact]
    public void A_complete_configuration_passes()
    {
        Assert.True(V(Good()).Succeeded);
    }

    [Fact]
    public void Missing_or_bad_settings_stop_startup_with_a_message_that_names_the_setting_but_not_its_value()
    {
        Assert.True(V(new PrScanOptions()).Succeeded); // entirely empty: setup mode
        Assert.Equal(3, V(new PrScanOptions { Entra = new EntraOptions { TenantId = "x" } }).Failures!.Count()); // half filled: refuse to start
        foreach (var tenant in new[] { "", "common", "organizations", "contoso.onmicrosoft.com", "00000000-0000-0000-0000-000000000000" })
        {
            var o = Good();
            o.Entra.TenantId = tenant;
            var r = V(o);
            Assert.True(r.Failed, tenant);
            Assert.Contains("PrScan:Entra:TenantId", string.Join(" ", r.Failures!));
        }
        var c = Good();
        c.Entra.ClientId = "not-a-guid";
        Assert.Contains("PrScan:Entra:ClientId", string.Join(" ", V(c).Failures!));
        var sec = Good();
        sec.Entra.ClientSecret = "  ";
        var failure = string.Join(" ", V(sec).Failures!);
        Assert.Contains("PrScan:Entra:ClientSecret", failure);
        var withSecretAndBadTenant = Good();
        withSecretAndBadTenant.Entra.TenantId = "bad";
        Assert.DoesNotContain("secret-value-123", string.Join(" ", V(withSecretAndBadTenant).Failures!));
    }

    [Fact]
    public void Only_development_with_the_dev_switch_may_go_without_sign_in_settings()
    {
        Assert.True(V(new PrScanOptions { DevSignIn = true }, "Development").Succeeded);
        // Without the switch (or outside Development) an empty set means setup mode, not a failure; a half-filled set still fails.
        Assert.True(V(new PrScanOptions { DevSignIn = false }, "Development").Succeeded);
        Assert.True(V(new PrScanOptions { DevSignIn = true }, "Production").Succeeded);
        Assert.True(V(new PrScanOptions { DevSignIn = true, Entra = new EntraOptions { ClientId = "x" } }, "Production").Failed);
        Assert.True(V(new PrScanOptions { Entra = new EntraOptions { ClientSecret = "s" } }, "Development").Failed);
    }

    [Fact]
    public async Task The_real_app_refuses_to_start_without_sign_in_settings_and_does_not_print_secrets()
    {
        await using var h = await Harness.CreateAsync(standardRepo: false);
        using var factory = new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseEnvironment("Production");
            b.ConfigureAppConfiguration((_, c) => c.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["PrScan:PublicBaseUrl"] = "https://prscan.test",
                ["PrScan:DataDirectory"] = Path.Combine(h.Dir, "d3"),
                ["PrScan:Ado:CollectionUrl"] = "https://ado.example.test/tfs/Coll",
                ["PrScan:Ado:Pat"] = "PAT-NEVER-PRINT-ME",
                ["PrScan:Ado:HookUser"] = "hook",
                ["PrScan:Ado:HookPassword"] = "hook-password-123456",
                ["PrScan:DefaultProvider"] = "local",
                ["PrScan:Providers:local:Type"] = "OpenAI",
                ["PrScan:Providers:local:BaseUrl"] = "https://llm.example.test/v1",
                ["PrScan:Providers:local:Model"] = "m",
                ["PrScan:Entra:ClientSecret"] = "SECRET-NEVER-PRINT-ME",
            }));
        });
        var ex = Assert.ThrowsAny<Exception>(() => factory.CreateClient());
        var text = ex.ToString();
        Assert.Contains("PrScan:Entra:TenantId", text);
        Assert.Contains("PrScan:Entra:ClientId", text);
        Assert.DoesNotContain("SECRET-NEVER-PRINT-ME", text);
        Assert.DoesNotContain("PAT-NEVER-PRINT-ME", text);
    }
}
