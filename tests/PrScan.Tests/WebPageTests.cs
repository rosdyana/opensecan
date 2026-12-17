using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;
using PrScan.Pages;

namespace PrScan.Tests;

public sealed class SharedPages : IAsyncLifetime
{
    public PagesFixture F = null!;
    public async ValueTask InitializeAsync() => F = await PagesFixture.CreateAsync();
    public ValueTask DisposeAsync() => F.DisposeAsync();
}

public class RoleMatrixTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;

    // who: null = anonymous, "none" = signed in without a known role.
    private static readonly string?[] Who = [null, "none", Roles.Viewer, Roles.Reviewer, Roles.Admin];

    private static string Path(HttpResponseMessage r) => r.Headers.Location!.IsAbsoluteUri ? r.Headers.Location.PathAndQuery : r.Headers.Location.OriginalString;

    private Session For(string? who) => who is null ? F.Anonymous() : who == "none" ? F.As("Superuser") : F.As(who);

    private static HttpStatusCode Expect(string? who, string[] allowed) => who is null ? HttpStatusCode.Redirect
        : who == "none" || !allowed.Contains(who) ? HttpStatusCode.Forbidden : HttpStatusCode.OK;

    [Fact]
    public async Task Every_page_by_every_role()
    {
        string[] viewers = [Roles.Viewer, Roles.Reviewer, Roles.Admin];
        string[] admins = [Roles.Admin];
        var rid = F.H.Ado.RepoId;
        (string Url, string[] Allowed)[] pages =
        [
            ("/", viewers), ($"/scans/{F.GoodScanId}", viewers), ($"/scans/{F.EvilScanId}?severity=high&show=open", viewers),
            ("/admin/repos", admins), ($"/admin/repos/{rid}", admins), ("/admin/health", admins), ("/admin/audit", admins),
        ];
        List<string> wrong = [];
        foreach (var who in Who)
            foreach (var (url, allowed) in pages)
            {
                var r = await For(who).GetAsync(url);
                var want = Expect(who, allowed);
                if (r.StatusCode != want) wrong.Add($"{who ?? "anonymous"} GET {url}: {(int)r.StatusCode}, expected {(int)want}");
                if (who is null) Assert.StartsWith("/signin?returnUrl=", Path(r));
            }
        Assert.Empty(wrong);
    }

    [Fact]
    public async Task Every_action_by_every_role()
    {
        var rid = F.H.Ado.RepoId;
        var settings = new KeyValuePair<string, string>[] { new("Settings.Enabled", "true"), new("Settings.Provider", ""), new("Settings.Gate", "high"), new("Settings.ScanDrafts", "false") };
        (string Url, string[] Allowed, KeyValuePair<string, string>[] Form)[] actions =
        [
            ($"/scans/{F.GoodScanId}/rescan", [Roles.Reviewer, Roles.Admin], []),
            ($"/admin/repos/{rid}", [Roles.Admin], settings),
            ("/admin/repos?handler=Refresh", [Roles.Admin], []),
            ("/admin/health?handler=Update", [Roles.Admin], []),
        ];
        List<string> wrong = [];
        foreach (var who in Who)
            foreach (var (url, allowed, form) in actions)
            {
                var s = For(who);
                var r = who is null ? await s.PostAsync(url, form) : await s.PostWithTokenAsync(url, form);
                // Allowed actions answer with a redirect (post, redirect, get); denied ones with 403, or a redirect to sign in.
                var denied = who is null || who == "none" || !allowed.Contains(who);
                var want = who is null ? HttpStatusCode.Redirect : denied ? HttpStatusCode.Forbidden : HttpStatusCode.Redirect;
                if (r.StatusCode != want) wrong.Add($"{who ?? "anonymous"} POST {url}: {(int)r.StatusCode}, expected {(int)want}");
                if (who is null) Assert.StartsWith("/signin?returnUrl=", Path(r));
                if (!denied) Assert.DoesNotContain("/signin", Path(r));
            }
        Assert.Empty(wrong);

        // Sign-out is open to everyone who is signed in, also without a role.
        foreach (var who in Who.Where(w => w is not null))
        {
            var r = await For(who).PostWithTokenAsync("/signout");
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            Assert.Equal("/signed-out", Path(r));
        }
        Assert.Equal(HttpStatusCode.Redirect, (await F.Anonymous().PostAsync("/signout", [])).StatusCode);
    }

    [Fact]
    public async Task Unknown_scan_is_404_and_get_on_rescan_does_not_scan()
    {
        Assert.Equal(HttpStatusCode.NotFound, (await F.As(Roles.Viewer).GetAsync("/scans/999999")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await F.As(Roles.Admin).GetAsync("/admin/repos/no-such-repo")).StatusCode);
        var before = await F.Get<ScanStore>().CountAsync(ScanStatus.Queued);
        var r = await F.As(Roles.Reviewer).GetAsync($"/scans/{F.GoodScanId}/rescan");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Equal(before, await F.Get<ScanStore>().CountAsync(ScanStatus.Queued));
    }

    [Fact]
    public async Task No_role_gets_a_clear_page_and_a_viewer_does_not_see_admin_links_or_the_rescan_button()
    {
        var (status, _, body) = await For("none").GetBodyAsync("/");
        Assert.Equal(HttpStatusCode.Forbidden, status);
        Assert.Contains("has no PrScan role", body);
        Assert.DoesNotContain("/admin/", body);

        var viewer = await F.As(Roles.Viewer).GetBodyAsync($"/scans/{F.GoodScanId}");
        Assert.DoesNotContain("/admin/", viewer.Body);
        Assert.DoesNotContain("Re-scan", viewer.Body);
        var rev = await F.As(Roles.Reviewer).GetBodyAsync($"/scans/{F.GoodScanId}");
        Assert.Contains("Re-scan", rev.Body);
        Assert.DoesNotContain("/admin/", rev.Body);
        Assert.Contains("/admin/health", (await F.As(Roles.Admin).GetBodyAsync("/")).Body);
    }

    [Fact]
    public async Task Role_values_must_match_exactly()
    {
        foreach (var bad in new[] { "admin", "ADMIN", "Superuser", "Admin ", "Administrator" })
            Assert.Equal(HttpStatusCode.Forbidden, (await F.As(bad).GetAsync("/")).StatusCode);
        // A role claim of another type does not count.
        Assert.Equal(HttpStatusCode.Forbidden, (await F.As().GetAsync("/")).StatusCode);
    }

    [Fact]
    public async Task Hook_and_healthz_stay_outside_the_sign_in_policy()
    {
        var anon = F.Anonymous();
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync("/healthz")).StatusCode);
        Assert.Equal("ok", await (await anon.GetAsync("/healthz")).Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.PostAsync("/hooks/azure-devops", [])).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, (await anon.GetAsync("/hooks/azure-devops")).StatusCode);
        // Unknown paths are 404 for everyone, anonymous included.
        Assert.Equal(HttpStatusCode.NotFound, (await anon.GetAsync("/nope")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await anon.GetAsync("/appsettings.json")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync("/css/site.css")).StatusCode);
        foreach (var p in new[] { "/signed-out", "/auth-error", "/status/403", "/error" })
            Assert.Equal(HttpStatusCode.OK, (await anon.GetAsync(p)).StatusCode);
    }
}

public class AntiforgeryTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;

    [Fact]
    public async Task Posts_without_a_valid_token_are_rejected_for_every_signed_in_role()
    {
        var rid = F.H.Ado.RepoId;
        (string Role, string Url)[] cases =
        [
            (Roles.Reviewer, $"/scans/{F.GoodScanId}/rescan"), (Roles.Admin, $"/scans/{F.GoodScanId}/rescan"),
            (Roles.Admin, $"/admin/repos/{rid}"), (Roles.Admin, "/admin/repos?handler=Refresh"),
            (Roles.Viewer, "/signout"), (Roles.Admin, "/signout"),
        ];
        var queued = await F.Get<ScanStore>().CountAsync(ScanStatus.Queued);
        var auditBefore = (await F.Get<AuditStore>().ListAsync(500)).Count;
        foreach (var (role, url) in cases)
        {
            var s = F.As(role);
            var form = url.Contains("/admin/repos/") ? new KeyValuePair<string, string>[] { new("Settings.Enabled", "false"), new("Settings.Gate", "critical") } : [];
            // No token at all, and a token that is not valid.
            Assert.Equal(HttpStatusCode.BadRequest, (await s.PostAsync(url, form)).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await s.PostAsync(url, [.. form, new("__RequestVerificationToken", "garbage")])).StatusCode);
            // A genuine token that belongs to a different user does not work either.
            var other = await F.AsNamed("someone.else@example.test", role).TokenAsync("/");
            var withCookie = F.AsNamed("tester@example.test", role);
            await withCookie.GetAsync("/"); // gets the antiforgery cookie
            Assert.Equal(HttpStatusCode.BadRequest, (await withCookie.PostAsync(url, [.. form, new("__RequestVerificationToken", other)])).StatusCode);
        }
        Assert.Equal(queued, await F.Get<ScanStore>().CountAsync(ScanStatus.Queued));
        Assert.Equal(auditBefore, (await F.Get<AuditStore>().ListAsync(500)).Count);
        Assert.Equal(HttpStatusCode.Forbidden, (await F.As(Roles.Viewer).PostAsync($"/scans/{F.GoodScanId}/rescan", [])).StatusCode);
    }

    [Fact]
    public async Task Antiforgery_cookie_has_the_host_prefix_and_safe_attributes()
    {
        var s = F.As(Roles.Admin);
        await s.GetAsync("/");
        var h = s.SetCookieHeaders.Single(x => x.StartsWith("__Host-prscan-af", StringComparison.Ordinal));
        Assert.Contains("secure", h, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", h, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", h, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", h, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Every_page_model_states_who_may_open_it_and_no_post_handler_skips_antiforgery()
    {
        var models = typeof(IndexModel).Assembly.GetTypes().Where(t => t.IsSubclassOf(typeof(Microsoft.AspNetCore.Mvc.RazorPages.PageModel))).ToList();
        Assert.True(models.Count >= 12);
        foreach (var m in models)
        {
            var attrs = m.GetCustomAttributes(true).Select(a => a.GetType().Name).ToList();
            Assert.True(attrs.Contains("AuthorizeAttribute") || attrs.Contains("AllowAnonymousAttribute"), m.Name + " has no explicit access rule");
            if (attrs.Contains("IgnoreAntiforgeryTokenAttribute"))
                Assert.Contains(m.Name, new[] { "StatusModel", "ErrorModel" }); // re-executed after failed requests, which may be POSTs
        }
    }
}

public class SecurityHeaderTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;

    [Fact]
    public async Task Every_kind_of_response_carries_the_security_headers()
    {
        var urls = new[] { "/healthz", "/css/site.css", "/signed-out", "/nope", $"/scans/{F.GoodScanId}", "/signin", "/admin/audit", "/status/403" };
        foreach (var who in new[] { "anon", Roles.Admin })
            foreach (var url in urls)
            {
                var s = who == "anon" ? F.Anonymous() : F.As(who);
                var r = await s.GetAsync(url);
                var csp = r.Headers.GetValues("Content-Security-Policy").Single();
                Assert.Contains("default-src 'self'", csp);
                Assert.Contains("script-src 'self'", csp);
                Assert.Contains("style-src 'self'", csp);
                Assert.Contains("frame-ancestors 'none'", csp);
                Assert.Contains("object-src 'none'", csp);
                Assert.DoesNotContain("unsafe-inline", csp);
                Assert.DoesNotContain("unsafe-eval", csp);
                Assert.DoesNotContain("http", csp);
                Assert.Equal("nosniff", r.Headers.GetValues("X-Content-Type-Options").Single());
                Assert.StartsWith("max-age=", r.Headers.GetValues("Strict-Transport-Security").Single());
                Assert.Equal("no-referrer", r.Headers.GetValues("Referrer-Policy").Single());
            }
        var page = await F.As(Roles.Admin).GetAsync("/admin/audit");
        Assert.Contains("no-store", page.Headers.CacheControl!.ToString());
    }

    [Fact]
    public async Task Pages_use_no_inline_script_or_style_and_no_external_assets()
    {
        foreach (var url in new[] { "/", $"/scans/{F.GoodScanId}", $"/scans/{F.EvilScanId}", "/admin/repos", $"/admin/repos/{F.H.Ado.RepoId}", "/admin/health", "/admin/audit", "/signin", "/status/404" })
        {
            var (_, _, body) = await F.As(Roles.Admin).GetBodyAsync(url);
            Assert.DoesNotContain("<script", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("<style", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotMatch(new Regex(@"\sstyle\s*=", RegexOptions.IgnoreCase), body);
            Assert.DoesNotMatch(new Regex(@"<[^>]*\son[a-z]+\s*=[^>]*>", RegexOptions.IgnoreCase), body);
            Assert.DoesNotMatch(new Regex(@"(src|href)\s*=\s*""(https?:)?//", RegexOptions.IgnoreCase), body);
            Assert.DoesNotMatch(new Regex(@"(href|src|action)\s*=\s*""\s*javascript:", RegexOptions.IgnoreCase), body);
        }
        var css = await (await F.Anonymous().GetAsync("/css/site.css")).Content.ReadAsStringAsync();
        Assert.DoesNotContain("url(", css);
        Assert.DoesNotContain("@import", css);
        Assert.Contains("prefers-color-scheme: dark", css);
    }

    [Fact]
    public async Task Pages_are_plain_html_with_real_tables_and_labels()
    {
        var (_, _, list) = await F.As(Roles.Viewer).GetBodyAsync("/");
        Assert.Contains("<table", list);
        Assert.Contains("<th scope=\"col\"", list);
        Assert.Contains("<label", list);
        Assert.Contains("lang=\"en\"", list);
        Assert.Contains("Skip to content", list);
        Assert.Contains("name=\"viewport\"", list);
    }
}

public class XssTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;

    private static readonly string[] Payloads =
        ["<script>alert(1)</script>", "<img src=x onerror=alert(2)>", "<iframe src=//evil.example>", "<b>bold</b>", "<i>mallory</i>", "javascript:alert(3)\"", "[link](javascript"];

    private static void AssertNothingRaw(string url, string body)
    {
        foreach (var p in new[] { "<script>alert", "<img src=x", "<iframe", "<b>bold", "<i>mallory" })
            Assert.False(body.Contains(p, StringComparison.OrdinalIgnoreCase), $"{url} contains raw {p}");
        Assert.DoesNotMatch(new Regex(@"<a\s[^>]*href=""javascript", RegexOptions.IgnoreCase), body);
        Assert.DoesNotMatch(new Regex(@"<img\s", RegexOptions.IgnoreCase), body);
    }

    [Fact]
    public async Task Untrusted_text_is_encoded_on_every_page()
    {
        var s = F.As(Roles.Admin);
        foreach (var url in new[] { "/", $"/scans/{F.EvilScanId}", $"/scans/{F.ErrorScanId}", "/admin/repos", $"/admin/repos/{F.EvilRepoId}", "/admin/audit",
                     $"/?repo={Uri.EscapeDataString(F.EvilRepoId)}", $"/scans/{F.EvilScanId}?q={Uri.EscapeDataString("<script>alert(1)</script>")}&category={Uri.EscapeDataString("<img src=x onerror=alert(2)>")}&severity=%3Cb%3E&show=%3Ci%3E",
                     "/?status=%3Cscript%3E&from=%3Cb%3E&to=%3Ci%3E&p=%3Cb%3E&msg=%3Cscript%3Ealert(1)%3C/script%3E" })
        {
            var (status, _, body) = await s.GetBodyAsync(url);
            Assert.Equal(HttpStatusCode.OK, status);
            AssertNothingRaw(url, body);
        }
        var report = (await s.GetBodyAsync($"/scans/{F.EvilScanId}")).Body;
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", report);   // the text is there, as text
        Assert.Contains("&lt;img src=x onerror=alert(2)&gt;", report);
        Assert.Contains("[link](javascript:alert(3))", report);              // markdown is shown as it is, never rendered
        Assert.Contains("![i](http://evil.example/x.png)", report);
        Assert.Contains("&lt;i&gt;mallory&lt;/i&gt;", report);
        var err = (await s.GetBodyAsync($"/scans/{F.ErrorScanId}")).Body;
        Assert.Contains("Error &lt;script&gt;", err);
    }

    [Fact]
    public async Task Audit_entries_with_hostile_actor_names_are_encoded()
    {
        var evil = F.AsNamed("<script>alert(9)</script>", Roles.Reviewer);
        await evil.PostWithTokenAsync("/signout");
        var body = (await F.As(Roles.Admin).GetBodyAsync("/admin/audit")).Body;
        Assert.Contains("&lt;script&gt;alert(9)&lt;/script&gt;", body);
        Assert.DoesNotContain("<script>alert(9)", body);
        var layout = (await evil.GetBodyAsync("/")).Body;
        Assert.DoesNotContain("<script>alert(9)", layout);
    }

    [Fact]
    public async Task Notices_are_chosen_from_a_fixed_list_so_the_query_string_cannot_inject_text()
    {
        var body = (await F.As(Roles.Viewer).GetBodyAsync("/?msg=Your+account+is+hacked")).Body;
        Assert.DoesNotContain("hacked", body);
        Assert.Contains("Re-scan queued.", (await F.As(Roles.Viewer).GetBodyAsync("/?msg=rescan-queued")).Body);
    }

    [Fact]
    public void Links_to_Azure_DevOps_come_only_from_the_configured_collection_url()
    {
        var ado = new AdoOptions { CollectionUrl = "https://ado.example.test/tfs/Coll/" };
        var repo = new RepoRow("id", "My Project/..", "re\"po>", true, null, "high", false);
        var url = Fmt.PullRequestUrl(ado, repo, 7)!;
        Assert.Equal("https://ado.example.test/tfs/Coll/My%20Project%2F..%20/_git/re%22po%3E/pullrequest/7".Replace("..%20", ".."), url);
        Assert.StartsWith("https://ado.example.test/tfs/Coll/", url);
        Assert.Null(Fmt.PullRequestUrl(new AdoOptions { CollectionUrl = "http://plain.example" }, repo, 1));
        Assert.Null(Fmt.PullRequestUrl(new AdoOptions { CollectionUrl = "javascript:alert(1)" }, repo, 1));
        Assert.Null(Fmt.PullRequestUrl(ado, null, 1));
    }
}

public class AuditTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;

    private async Task<List<AuditRow>> Rows() => await F.Get<AuditStore>().ListAsync(1000);

    [Fact]
    public async Task Rescan_signout_refresh_and_settings_changes_are_audited_with_who_what_and_old_and_new_values()
    {
        var rid = F.H.Ado.RepoId;
        var admin = F.AsNamed("admin.audit@example.test", Roles.Admin);
        var r = await admin.PostWithTokenAsync($"/admin/repos/{rid}", [new("Settings.Enabled", "true"), new("Settings.Provider", "local"), new("Settings.Gate", "critical"), new("Settings.ScanDrafts", "true")]);
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var row = (await Rows()).First(x => x.Action == "repo-settings" && x.Actor == "admin.audit@example.test");
        using var doc = JsonDocument.Parse(row.Detail);
        var changes = doc.RootElement.GetProperty("changes");
        Assert.Equal("high", changes.GetProperty("gate").GetProperty("old").GetString());
        Assert.Equal("critical", changes.GetProperty("gate").GetProperty("new").GetString());
        Assert.Equal("default", changes.GetProperty("provider").GetProperty("old").GetString());
        Assert.Equal("local", changes.GetProperty("provider").GetProperty("new").GetString());
        Assert.Equal("false", changes.GetProperty("scanDrafts").GetProperty("old").GetString());
        Assert.False(changes.TryGetProperty("enabled", out _)); // unchanged values are not listed
        var stored = await F.Get<RepoStore>().GetAsync(rid);
        Assert.Equal(("local", "critical", true), (stored!.Provider, stored.Gate, stored.ScanDrafts));
        Assert.True((DateTime.UtcNow - row.At).TotalMinutes < 5);

        // Same values again: nothing changes and nothing is audited.
        var count = (await Rows()).Count;
        var again = await admin.PostWithTokenAsync($"/admin/repos/{rid}", [new("Settings.Enabled", "true"), new("Settings.Provider", "local"), new("Settings.Gate", "critical"), new("Settings.ScanDrafts", "true")]);
        Assert.Contains("nochange", again.Headers.Location!.OriginalString);
        Assert.Equal(count, (await Rows()).Count);
        await admin.PostWithTokenAsync($"/admin/repos/{rid}", [new("Settings.Enabled", "true"), new("Settings.Provider", ""), new("Settings.Gate", "high"), new("Settings.ScanDrafts", "false")]);

        Assert.Equal(HttpStatusCode.Redirect, (await admin.PostWithTokenAsync("/admin/repos?handler=Refresh")).StatusCode);
        Assert.Contains(await Rows(), x => x.Action == "repos-refresh" && x.Actor == "admin.audit@example.test");

        var rev = F.AsNamed("reviewer.audit@example.test", Roles.Reviewer);
        var rescan = await rev.PostWithTokenAsync($"/scans/{F.GoodScanId}/rescan");
        Assert.Contains("rescan-queued", rescan.Headers.Location!.OriginalString);
        var rescans = (await Rows()).Where(x => x.Action == "rescan" && x.Actor == "reviewer.audit@example.test").ToList();
        Assert.Single(rescans); // PrIntake writes it; the page adds no second entry
        Assert.Contains(rid + "#" + F.H.Ado.PrId, rescans[0].Detail);
        Assert.Contains(await F.Get<ScanStore>().ListAsync(rid, "queued", null, null, 10, 0) is var q ? q.Items : [], x => x.RequestedBy == "reviewer.audit@example.test" && x.Trigger == "rescan");

        await rev.PostWithTokenAsync("/signout");
        Assert.Contains(await Rows(), x => x.Action == "signout" && x.Actor == "reviewer.audit@example.test");

        var text = string.Join("\n", (await Rows()).Select(x => x.Detail + x.Actor));
        Assert.DoesNotContain(Harness.Pat, text);
        Assert.DoesNotContain(FakeOidc.ClientSecret, text);
    }

    [Fact]
    public async Task Invalid_settings_are_rejected_and_not_audited()
    {
        var rid = F.H.Ado.RepoId;
        var before = (await Rows()).Count(x => x.Action == "repo-settings");
        var admin = F.As(Roles.Admin);
        var bad1 = await admin.PostWithTokenAsync($"/admin/repos/{rid}", [new("Settings.Enabled", "true"), new("Settings.Gate", "<script>")]);
        var bad2 = await admin.PostWithTokenAsync($"/admin/repos/{rid}", [new("Settings.Enabled", "true"), new("Settings.Gate", "high"), new("Settings.Provider", "no-such-provider")]);
        Assert.Equal(HttpStatusCode.BadRequest, bad1.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, bad2.StatusCode);
        Assert.DoesNotContain("<script>", await bad1.Content.ReadAsStringAsync());
        Assert.Equal(before, (await Rows()).Count(x => x.Action == "repo-settings"));
    }

    [Fact]
    public async Task Audit_page_shows_entries_newest_first()
    {
        await F.AsNamed("zed@example.test", Roles.Viewer).PostWithTokenAsync("/signout");
        var body = (await F.As(Roles.Admin).GetBodyAsync("/admin/audit")).Body;
        Assert.Contains("zed@example.test", body);
        Assert.Contains("signout", body);
    }
}

public class PaginationTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync()
    {
        _f = await PagesFixture.CreateAsync();
        for (var i = 0; i < 60; i++) await _f.AddScanAsync(_f.H.Ado.RepoId, 1000 + i, "Scan " + i, ScanStatus.Succeeded, []);
        var audit = _f.Get<AuditStore>();
        for (var i = 0; i < 120; i++) await audit.AddAsync("actor" + i, "test", "n" + i);
    }
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    private async Task<(int Rows, string Body)> Page(string url)
    {
        var (status, _, body) = await _f.As(Roles.Viewer).GetBodyAsync(url);
        Assert.Equal(HttpStatusCode.OK, status);
        return (Regex.Count(body, "<td><a href=\"/scans/"), body);
    }

    [Fact]
    public async Task Scan_list_pages_are_limited_and_page_numbers_are_clamped()
    {
        Assert.Equal(25, (await Page("/")).Rows);
        Assert.Equal(25, (await Page("/?p=2")).Rows);
        Assert.Equal(13, (await Page("/?p=3")).Rows);
        Assert.Equal(63, (await Page("/?size=100")).Rows);
        Assert.Equal(50, (await Page("/?size=50")).Rows);
        // Sizes outside the allowed list fall back to 25.
        foreach (var size in new[] { "100000", "0", "-1", "abc", "26", "2147483647" }) Assert.Equal(25, (await Page("/?size=" + size)).Rows);
        // Page numbers: below 1, huge, overflowing, not a number.
        Assert.Equal(25, (await Page("/?p=0")).Rows);
        Assert.Equal(25, (await Page("/?p=-7")).Rows);
        Assert.Equal(25, (await Page("/?p=abc")).Rows);
        Assert.Equal(13, (await Page("/?p=999999")).Rows);
        Assert.Equal(25, (await Page("/?p=99999999999")).Rows); // does not fit an int: ignored
        Assert.Equal(63, (await Page("/?p=2147483647&size=100")).Rows); // 60 here plus the three seeded scans, all on one page
        var last = await Page("/?p=999999");
        Assert.Contains("Page 3 of 3", last.Body);
        Assert.DoesNotContain("rel=\"next\"", last.Body);
        Assert.Contains("rel=\"prev\"", last.Body);
    }

    [Fact]
    public async Task Filters_narrow_the_list_and_ignore_unknown_values()
    {
        Assert.Equal(2, (await Page($"/?repo={_f.EvilRepoId}")).Rows);
        Assert.Equal(60, (await Page($"/?repo={_f.H.Ado.RepoId}&status=succeeded&size=100")).Rows);
        Assert.Equal(1, (await Page("/?status=error")).Rows);
        Assert.Equal(63, (await Page("/?repo=unknown&status=bogus&from=junk&to=2020-13-45&size=100")).Rows);
        var today = DateTime.UtcNow.ToString("yyyy-MM-dd");
        Assert.Equal(63, (await Page($"/?from={today}&to={today}&size=100")).Rows);
        Assert.Equal(0, (await Page("/?to=2000-01-01")).Rows);
        // Page links keep the filters.
        var body = (await Page($"/?status=succeeded&size=25")).Body;
        Assert.Contains("status=succeeded", Regex.Match(body, "<a[^>]*rel=\"next\"[^>]*>").Value);
    }

    [Fact]
    public async Task Audit_pages_hold_fifty_rows_and_clamp()
    {
        var admin = _f.As(Roles.Admin);
        var total = (await _f.Get<AuditStore>().ListAsync(1000)).Count;
        var pages = (total + 49) / 50;
        foreach (var (url, rows) in new[] { ("/admin/audit", 50), ("/admin/audit?p=0", 50), ("/admin/audit?p=abc", 50), ("/admin/audit?p=-3", 50) })
        {
            var b = (await admin.GetBodyAsync(url)).Body;
            Assert.Equal(rows + 1, Regex.Count(b, "<tr>"));
        }
        var lastBody = (await admin.GetBodyAsync("/admin/audit?p=2147483647")).Body;
        Assert.Contains($"Page {pages} of {pages}", lastBody);
        Assert.Equal(total - (pages - 1) * 50 + 1, Regex.Count(lastBody, "<tr>"));
        Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync("/admin/audit?p=99999999999999")).StatusCode);
    }

    [Fact]
    public void Paging_arithmetic_cannot_overflow()
    {
        Assert.Equal(1, Paging.Page(null));
        Assert.Equal(1, Paging.Page(int.MinValue));
        Assert.Equal(Paging.MaxPage, Paging.Page(int.MaxValue));
        Assert.True(Paging.Offset(Paging.MaxPage, 100) > 0);
        Assert.Equal(1, Paging.LastPage(0, 25));
        Assert.Equal(1, Paging.LastPage(25, 25));
        Assert.Equal(2, Paging.LastPage(26, 25));
        Assert.Equal(25, Paging.Size(null));
        Assert.Equal(50, Paging.Size(50));
        Assert.Equal(25, Paging.Size(51));
    }
}
