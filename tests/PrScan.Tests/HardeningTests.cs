using System.Net;
using System.Web;
using PrScan.Auth;

namespace PrScan.Tests;

public class ErrorResponseTests
{
    [Fact]
    public async Task A_failed_request_still_carries_the_security_headers_and_leaks_nothing()
    {
        await using var f = await PagesFixture.CreateAsync(adoThrows: true);
        var admin = f.As(Roles.Admin);
        var r = await admin.PostWithTokenAsync("/admin/repos?handler=Refresh");
        Assert.Equal(HttpStatusCode.InternalServerError, r.StatusCode);
        var body = await r.Content.ReadAsStringAsync();
        Assert.Contains("Something went wrong", body);
        Assert.DoesNotContain("boom", body);
        Assert.DoesNotContain("InvalidOperationException", body);
        Assert.Contains("default-src 'self'", r.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("nosniff", r.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.StartsWith("max-age=", r.Headers.GetValues("Strict-Transport-Security").Single());
        Assert.Contains("no-store", r.Headers.CacheControl!.ToString());
    }
}

public class SignOutEndpointTests
{
    [Fact]
    public async Task The_handlers_own_remote_sign_out_endpoints_do_not_exist_and_cannot_end_a_session()
    {
        await using var f = await PagesFixture.CreateAsync();
        var s = f.As(Roles.Admin);
        foreach (var url in new[] { "/signout-oidc?iss=x&sid=y", "/signout-callback-oidc", "/signout-oidc" })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await s.GetAsync(url)).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await f.Anonymous().GetAsync(url)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/admin/audit")).StatusCode);
    }
}

public class SubPathTests
{
    [Fact]
    public async Task The_app_works_under_an_iis_virtual_path()
    {
        await using var f = await PagesFixture.CreateAsync(pathBase: "/app");
        var anon = f.Anonymous();
        var r = await anon.GetAsync("/app/");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal("https://localhost/app/signin?returnUrl=%2Fapp%2F", r.Headers.Location!.ToString());

        var admin = f.As(Roles.Admin);
        var (status, _, html) = await admin.GetBodyAsync("/app/");
        Assert.Equal(HttpStatusCode.OK, status);
        Assert.Contains("href=\"/app/css/site.css\"", html);
        Assert.Contains($"href=\"/app/scans/{f.GoodScanId}\"", html);
        Assert.Contains("href=\"/app/admin/audit\"", html);
        Assert.Contains("action=\"/app/signout\"", html);
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync("/app/css/site.css")).StatusCode);

        // Pages and actions keep their redirects under the path, and the cookies stay on the whole host.
        var rescan = await f.As(Roles.Reviewer).PostWithTokenAsync($"/app/scans/{f.GoodScanId}/rescan", tokenPage: "/app/");
        Assert.StartsWith("/app/scans/", rescan.Headers.Location!.OriginalString);
        var s = f.As(Roles.Viewer);
        await s.GetAsync("/app/");
        Assert.Contains("path=/;", s.SetCookieHeaders.Single(h => h.StartsWith("__Host-prscan-af", StringComparison.Ordinal)) + ";", StringComparison.OrdinalIgnoreCase);
        var signout = await s.PostWithTokenAsync("/app/signout", tokenPage: "/app/");
        Assert.Equal("/app/signed-out", signout.Headers.Location!.OriginalString);
    }

    [Fact]
    public async Task The_sign_in_flow_uses_the_virtual_path_in_the_redirect_uri_and_the_return_url()
    {
        await using var f = await PagesFixture.CreateAsync(pathBase: "/app");
        await f.Get<PrScan.Data.UserStore>().SeedAsync("object-1", "alice@example.test", "Admin");
        var s = f.Anonymous();
        var r = await s.GetAsync("/app/signin?returnUrl=" + Uri.EscapeDataString("/app/admin/audit"));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var q = HttpUtility.ParseQueryString(r.Headers.Location!.Query);
        Assert.Equal("https://localhost/app/signin-oidc", q["redirect_uri"]);
        foreach (var h in s.SetCookieHeaders) Assert.Contains("path=/", h, StringComparison.OrdinalIgnoreCase);
        f.Oidc.Nonce = q["nonce"]!;
        var cb = await s.GetAsync("/app/signin-oidc?code=abc&state=" + Uri.EscapeDataString(q["state"]!));
        Assert.Equal(HttpStatusCode.Redirect, cb.StatusCode);
        Assert.Equal("/app/admin/audit", cb.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/app/admin/audit")).StatusCode);

        // A return URL that is outside the application path but still local falls back to being served as given; off-site never is.
        var evil = await f.Anonymous().GetAsync("/app/signin?returnUrl=" + Uri.EscapeDataString("//evil.example"));
        var q2 = HttpUtility.ParseQueryString(evil.Headers.Location!.Query);
        Assert.Equal("https://localhost/app/signin-oidc", q2["redirect_uri"]);
    }
}
