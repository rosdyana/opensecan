using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Tests;

/// <summary>Azure DevOps as the extension API sees it: the answer depends on the bearer value.</summary>
public sealed class FakeAdoUsers : LoopbackServer
{
    public static Task<FakeAdoUsers> CreateAsync() => new FakeAdoUsers().StartAsync<FakeAdoUsers>();

    protected override async Task HandleAsync(HttpContext ctx, string body)
    {
        var auth = ctx.Request.Headers.Authorization.ToString();
        var path = ctx.Request.Path.Value!;
        if (auth.StartsWith("Basic ") && BotPr is { } pr && path.Contains("/pullrequests/"))
        {
            await Json(ctx, pr); // PrScan's own bot reading the pull request before it queues a re-scan
            return;
        }
        if (auth.StartsWith("Bearer good-") || auth.StartsWith("Bearer noread-"))
        {
            if (path == "/_apis/connectionData")
            {
                await Json(ctx, """{"authenticatedUser":{"id":"u-1","providerDisplayName":"Alice Dev","properties":{"Account":{"$type":"System.String","$value":"CORP\\alice"}}}}""");
                return;
            }
            if (auth.StartsWith("Bearer good-") && path.StartsWith("/_apis/git/repositories/"))
            {
                await Json(ctx, new { id = "x" });
                return;
            }
            await Json(ctx, new { message = "no such thing" }, 404);
            return;
        }
        ctx.Response.StatusCode = 401;
    }

    /// <summary>What the bot account sees for any pull request; null answers 401 like other unknown callers.</summary>
    public System.Text.Json.Nodes.JsonObject? BotPr;

    public int Count(string pathPrefix, string bearer) =>
        Snapshot().Count(r => r.Path.StartsWith(pathPrefix) && r.Auth == "Bearer " + bearer);
}

public class ExtApiTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    private FakeAdoUsers _ado = null!;
    private readonly CapturingLogs _logs = new();
    private string Repo => _f.H.Ado.RepoId;
    private string Origin => _ado.Url;

    public async ValueTask InitializeAsync()
    {
        _ado = await FakeAdoUsers.CreateAsync();
        _f = await PagesFixture.CreateAsync(collectionUrl: _ado.Url, configureServices: s => s.AddLogging(b => b.AddProvider(_logs)));
    }

    public async ValueTask DisposeAsync()
    {
        await _f.DisposeAsync();
        await _ado.DisposeAsync();
    }

    private HttpClient Client(string? bearer) => McpKit.Http(_f, bearer);

    private static async Task<(HttpResponseMessage R, JsonElement J)> GetJsonAsync(HttpClient c, string url)
    {
        var r = await c.GetAsync(url);
        var text = await r.Content.ReadAsStringAsync();
        return (r, text.StartsWith('{') ? JsonDocument.Parse(text).RootElement.Clone() : default);
    }

    [Fact]
    public async Task A_readable_pull_request_returns_the_open_findings_in_the_documented_shape()
    {
        await _f.AddScanAsync(Repo, 56, "Many kinds", ScanStatus.Failed,
        [
            PagesFixture.Finding(Repo, 56, "a", "low", "bug", "z.cs", 1, "Low one", "body low", "fix low"),
            PagesFixture.Finding(Repo, 56, "b", "critical", "security", "a.cs", 4, "Critical one", "body crit"),
            PagesFixture.Finding(Repo, 56, "c", "high", "bug", "old.cs", 1, "Existing", "was there") with { Existing = true },
            PagesFixture.Finding(Repo, 56, "d", "medium", "bug", "w.cs", 1, "Waived", "x", waived: true, waivedBy: "A"),
        ]);
        using var c = Client("good-1");
        var (r, j) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={Repo}&pullRequestId=56");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.StartsWith("application/json", r.Content.Headers.ContentType!.ToString());
        Assert.Equal("no-store", r.Headers.CacheControl!.ToString());
        Assert.True(j.GetProperty("enabled").GetBoolean());
        var scan = j.GetProperty("scan");
        Assert.Equal("failed", scan.GetProperty("status").GetString());
        Assert.Equal("failed", scan.GetProperty("result").GetString());
        Assert.Equal(new string('a', 40), scan.GetProperty("commit").GetString());
        Assert.StartsWith("https://prscan.test/app/scans/", scan.GetProperty("reportUrl").GetString());
        Assert.Equal(JsonValueKind.String, scan.GetProperty("finishedAt").ValueKind);
        Assert.Equal(2, j.GetProperty("openCount").GetInt32());
        Assert.Equal(1, j.GetProperty("reportOnlyCount").GetInt32());
        var sev = j.GetProperty("bySeverity");
        Assert.Equal((1, 0, 0, 1), (sev.GetProperty("critical").GetInt32(), sev.GetProperty("high").GetInt32(), sev.GetProperty("medium").GetInt32(), sev.GetProperty("low").GetInt32()));
        var list = j.GetProperty("findings").EnumerateArray().ToList();
        Assert.Equal(["Critical one", "Low one"], list.Select(x => x.GetProperty("title").GetString()));
        var f = list[0];
        Assert.Equal(["id", "severity", "category", "source", "file", "line", "title", "explanation", "suggestion"], f.EnumerateObject().Select(p => p.Name));
        Assert.Equal("security", f.GetProperty("category").GetString());
        Assert.Equal("ai", f.GetProperty("source").GetString());
        Assert.Equal(JsonValueKind.Null, f.GetProperty("suggestion").ValueKind);
        // The seeded pull request has its own open findings, nothing else mixes in.
        var (_, seeded) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={Repo}&pullRequestId={_f.H.Ado.PrId}");
        Assert.Equal(2, seeded.GetProperty("openCount").GetInt32());
    }

    [Fact]
    public async Task Anyone_who_can_read_the_pull_request_can_queue_a_rescan_once_and_it_is_audited_with_their_account()
    {
        _ado.BotPr = _f.H.Ado.Pr();
        var prId = _f.H.Ado.PrId;
        using var c = Client("good-r");
        var url = $"/api/ext/pr/rescan?repositoryId={Repo}&pullRequestId={prId}";
        var r = await c.PostAsync(url, null);
        var j = JsonDocument.Parse(await r.Content.ReadAsStringAsync()).RootElement;
        Assert.Equal(HttpStatusCode.Accepted, r.StatusCode);
        Assert.True(j.GetProperty("queued").GetBoolean());
        Assert.Equal("queued", j.GetProperty("status").GetString());
        Assert.StartsWith("https://prscan.test/app/scans/", j.GetProperty("reportUrl").GetString());
        // The tab's next read shows the queued scan, so it keeps refreshing until the result is in.
        var (_, now) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={Repo}&pullRequestId={prId}");
        Assert.Equal("queued", now.GetProperty("scan").GetProperty("status").GetString());
        Assert.Equal(j.GetProperty("scanId").GetInt64(), now.GetProperty("scan").GetProperty("id").GetInt64());
        // A second press while that scan waits queues nothing.
        Assert.Equal(HttpStatusCode.Conflict, (await c.PostAsync(url, null)).StatusCode);
        var audit = await _f.Get<AuditStore>().ListAsync(50, 0, default);
        Assert.Contains(audit, a => a.Action == "rescan" && a.Actor.StartsWith("CORP\\alice") && a.Actor.Contains("extension"));
    }

    [Fact]
    public async Task A_rescan_needs_read_access_to_the_pull_request_and_an_enabled_repository()
    {
        _ado.BotPr = _f.H.Ado.Pr();
        var url = $"/api/ext/pr/rescan?repositoryId={Repo}&pullRequestId={_f.H.Ado.PrId}";
        using (var noread = Client("noread-1")) Assert.Equal(HttpStatusCode.NotFound, (await noread.PostAsync(url, null)).StatusCode);
        using (var bad = Client("bad-1")) Assert.Equal(HttpStatusCode.Unauthorized, (await bad.PostAsync(url, null)).StatusCode);
        using (var pat = Client("prscan_abc")) Assert.Equal(HttpStatusCode.Unauthorized, (await pat.PostAsync(url, null)).StatusCode);
        using var c = Client("good-1");
        Assert.Equal(HttpStatusCode.BadRequest, (await c.PostAsync($"/api/ext/pr/rescan?repositoryId=nope&pullRequestId=1", null)).StatusCode);
        var unknown = Guid.NewGuid().ToString("D");
        Assert.Equal(HttpStatusCode.Conflict, (await c.PostAsync($"/api/ext/pr/rescan?repositoryId={unknown}&pullRequestId=1", null)).StatusCode);
    }

    [Fact]
    public async Task A_pull_request_without_a_scan_has_a_null_scan()
    {
        using var c = Client("good-1");
        var (r, j) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={Repo}&pullRequestId=4242");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.True(j.GetProperty("enabled").GetBoolean());
        Assert.Equal(JsonValueKind.Null, j.GetProperty("scan").ValueKind);
        Assert.Equal(0, j.GetProperty("openCount").GetInt32());
    }

    [Fact]
    public async Task A_token_azure_devops_rejects_is_401_and_a_pr_it_cannot_read_is_404()
    {
        using (var c = Client("bad-1"))
        {
            var (r, j) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={Repo}&pullRequestId=7");
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
            Assert.Empty(r.Headers.WwwAuthenticate);
            Assert.True(j.TryGetProperty("error", out _));
        }
        using (var c = Client("noread-1"))
        {
            foreach (var url in new[] { $"/api/ext/pr?repositoryId={Repo}&pullRequestId=7", $"/api/ext/repo?repositoryId={Repo}" })
            {
                var (r, j) = await GetJsonAsync(c, url);
                Assert.Equal(HttpStatusCode.NotFound, r.StatusCode);
                Assert.False(j.TryGetProperty("openCount", out _));
            }
        }
    }

    [Fact]
    public async Task An_unknown_or_disabled_repository_answers_enabled_false_with_no_data()
    {
        var disabled = "22222222-2222-4222-8222-222222222222";
        await _f.Get<RepoStore>().UpsertDiscoveredAsync(disabled, "proj", "off");
        using var c = Client("good-1");
        foreach (var id in new[] { "33333333-3333-4333-8333-333333333333", disabled })
        {
            var (r, j) = await GetJsonAsync(c, $"/api/ext/pr?repositoryId={id}&pullRequestId=7");
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.False(j.GetProperty("enabled").GetBoolean());
            Assert.Equal(JsonValueKind.Null, j.GetProperty("scan").ValueKind);
            Assert.Equal(0, j.GetProperty("findings").GetArrayLength());
            var (_, rj) = await GetJsonAsync(c, $"/api/ext/repo?repositoryId={id}");
            Assert.False(rj.GetProperty("enabled").GetBoolean());
            Assert.Equal(0, rj.GetProperty("scans").GetArrayLength());
        }
    }

    [Fact]
    public async Task Bad_parameters_are_400_before_anything_is_asked_of_azure_devops()
    {
        using var c = Client("good-1");
        foreach (var url in new[] { "/api/ext/pr?repositoryId=not-a-guid&pullRequestId=1", $"/api/ext/pr?repositoryId={Repo}&pullRequestId=0",
                     $"/api/ext/pr?repositoryId={Repo}", "/api/ext/repo", "/api/ext/repo?repositoryId=../x" })
            Assert.Equal(HttpStatusCode.BadRequest, (await c.GetAsync(url)).StatusCode);
        Assert.DoesNotContain(_ado.Snapshot(), r => r.Path.Contains("repositories"));
    }

    [Fact]
    public async Task Only_the_azure_devops_token_works_here_a_prscan_token_and_the_cookie_do_not()
    {
        var pat = await McpKit.MakeTokenAsync(_f, "viewer-1", [Roles.Viewer]);
        Assert.StartsWith("prscan_", pat);
        using (var c = Client(pat))
            Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync($"/api/ext/repo?repositoryId={Repo}")).StatusCode);
        Assert.Empty(_ado.Snapshot()); // the PrScan token was not even forwarded

        var s = _f.As(Roles.Admin);
        var r = await s.GetAsync($"/api/ext/repo?repositoryId={Repo}");
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        Assert.Null(r.Headers.Location);

        using (var c = Client(new string('x', 9000)))
            Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync($"/api/ext/repo?repositoryId={Repo}")).StatusCode);
        Assert.Empty(_ado.Snapshot());
    }

    [Fact]
    public async Task The_azure_devops_token_authenticates_neither_mcp_nor_pages()
    {
        using var c = Client("good-1");
        var mcp = await c.SendAsync(McpKit.Initialize());
        Assert.Equal(HttpStatusCode.Unauthorized, mcp.StatusCode);
        var page = await c.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, page.StatusCode);
        Assert.Contains("/signin", page.Headers.Location!.OriginalString);
        Assert.Empty(_ado.Snapshot());
    }

    [Fact]
    public async Task Preflight_from_the_allowed_origin_succeeds_without_credentials_and_others_get_no_cors_headers()
    {
        using var c = Client(null);
        HttpRequestMessage Pre(string origin)
        {
            var req = new HttpRequestMessage(HttpMethod.Options, $"/api/ext/pr?repositoryId={Repo}&pullRequestId=7");
            req.Headers.TryAddWithoutValidation("Origin", origin);
            req.Headers.TryAddWithoutValidation("Access-Control-Request-Method", "GET");
            req.Headers.TryAddWithoutValidation("Access-Control-Request-Headers", "authorization");
            return req;
        }
        var ok = await c.SendAsync(Pre(Origin));
        Assert.Equal(HttpStatusCode.NoContent, ok.StatusCode);
        Assert.Equal(Origin, ok.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.Contains("GET", string.Join(",", ok.Headers.GetValues("Access-Control-Allow-Methods")));
        Assert.Contains("Authorization", string.Join(",", ok.Headers.GetValues("Access-Control-Allow-Headers")), StringComparison.OrdinalIgnoreCase);
        Assert.Equal("600", ok.Headers.GetValues("Access-Control-Max-Age").Single());
        Assert.False(ok.Headers.Contains("Access-Control-Allow-Credentials"));

        var other = await c.SendAsync(Pre("https://evil.example"));
        Assert.False(other.Headers.Contains("Access-Control-Allow-Origin"));
        Assert.False(other.Headers.Contains("Access-Control-Allow-Methods"));

        // A real call from the allowed origin carries the header (also on the 401 so the browser can read it); other pages carry none.
        var get = new HttpRequestMessage(HttpMethod.Get, $"/api/ext/repo?repositoryId={Repo}");
        get.Headers.TryAddWithoutValidation("Origin", Origin);
        var denied = await c.SendAsync(get);
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(Origin, denied.Headers.GetValues("Access-Control-Allow-Origin").Single());
        var page = new HttpRequestMessage(HttpMethod.Get, "/healthz");
        page.Headers.TryAddWithoutValidation("Origin", Origin);
        Assert.False((await c.SendAsync(page)).Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task Two_calls_with_one_token_ask_azure_devops_once_and_a_rejection_is_remembered_too()
    {
        using var c = Client("good-cache");
        for (var i = 0; i < 2; i++)
            Assert.Equal(HttpStatusCode.OK, (await c.GetAsync($"/api/ext/pr?repositoryId={Repo}&pullRequestId=7")).StatusCode);
        Assert.Equal(1, _ado.Count("/_apis/connectionData", "good-cache"));
        Assert.Equal(1, _ado.Count($"/_apis/git/repositories/{Repo}/pullrequests/7", "good-cache"));
        Assert.Contains(_ado.Snapshot(), r => r.Path.Contains("api-version=7.1"));
        // A different PR needs its own access check, but not another identity check.
        await c.GetAsync($"/api/ext/pr?repositoryId={Repo}&pullRequestId=8");
        Assert.Equal(1, _ado.Count("/_apis/connectionData", "good-cache"));

        using var bad = Client("bad-cache");
        for (var i = 0; i < 2; i++) await bad.GetAsync($"/api/ext/repo?repositoryId={Repo}");
        Assert.Equal(1, _ado.Count("/_apis/connectionData", "bad-cache"));
    }

    [Fact]
    public async Task The_token_never_appears_in_the_logs()
    {
        using (var c = Client("good-secret-value")) await c.GetAsync($"/api/ext/pr?repositoryId={Repo}&pullRequestId=7");
        using (var c = Client("bad-secret-value")) await c.GetAsync($"/api/ext/pr?repositoryId={Repo}&pullRequestId=7");
        await _ado.DisposeAsync(); // now Azure DevOps cannot be reached: the warning must not hold the token either
        using (var c = Client("good-unreachable-secret")) await c.GetAsync($"/api/ext/pr?repositoryId={Repo}&pullRequestId=7");
        var all = _logs.All();
        Assert.Contains("extension read of a pull request", all);
        Assert.Contains("could not be reached", all);
        Assert.DoesNotContain("secret", all);
        Assert.DoesNotContain("good-", all);
    }

    [Fact]
    public async Task Unreachable_azure_devops_is_not_a_success_for_anyone()
    {
        await _ado.DisposeAsync();
        using var c = Client("good-down");
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.GetAsync($"/api/ext/repo?repositoryId={Repo}")).StatusCode);
    }

    [Fact]
    public async Task The_repo_endpoint_lists_the_latest_scans_capped_at_50()
    {
        var repo = "44444444-4444-4444-8444-444444444444";
        await _f.Get<RepoStore>().UpsertDiscoveredAsync(repo, "proj", "many");
        await _f.Get<RepoStore>().UpdateSettingsAsync(repo, true, null, "high", false);
        for (var pr = 100; pr < 155; pr++) await _f.AddScanAsync(repo, pr, "PR " + pr, ScanStatus.Succeeded, []);
        using var c = Client("good-1");
        var (r, j) = await GetJsonAsync(c, $"/api/ext/repo?repositoryId={repo}");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.True(j.GetProperty("enabled").GetBoolean());
        var scans = j.GetProperty("scans").EnumerateArray().ToList();
        Assert.Equal(50, scans.Count);
        Assert.Equal(154, scans[0].GetProperty("pullRequestId").GetInt32()); // newest first
        Assert.Equal(["id", "pullRequestId", "title", "status", "result", "finishedAt", "reportUrl"], scans[0].EnumerateObject().Select(p => p.Name));
        Assert.Equal("succeeded", scans[0].GetProperty("result").GetString());
        Assert.StartsWith("https://prscan.test/app/scans/", scans[0].GetProperty("reportUrl").GetString());
    }

    [Fact]
    public void Allowed_origins_default_to_the_collection_origin_and_are_validated()
    {
        var ado = new AdoOptions { CollectionUrl = "https://tfs.example.com:8443/tfs/DefaultCollection" };
        Assert.Equal(["https://tfs.example.com:8443"], new ExtensionOptions().EffectiveOrigins(ado));
        Assert.Equal(["https://x.example"], new ExtensionOptions { AllowedOrigins = ["https://x.example"] }.EffectiveOrigins(ado));
        Assert.Empty(new ExtensionOptions().EffectiveOrigins(new AdoOptions()));

        static bool Valid(string origin) => new PrScanOptionsValidator().Validate(null, new PrScanOptions
        {
            PublicBaseUrl = "https://prscan.test", DataDirectory = Path.GetTempPath(), Extension = new ExtensionOptions { AllowedOrigins = [origin] },
        }).Succeeded;
        Assert.True(Valid("https://tfs.example.com"));
        Assert.True(Valid("https://tfs.example.com:8443"));
        Assert.True(Valid("http://localhost:5000"));
        Assert.False(Valid("http://tfs.example.com"));
        Assert.False(Valid("https://tfs.example.com/"));
        Assert.False(Valid("https://tfs.example.com/tfs"));
        Assert.False(Valid("tfs.example.com"));
        Assert.False(Valid("https://user@tfs.example.com"));
        Assert.False(Valid("*"));
    }
}

public class ExtApiSetupTests
{
    [Fact]
    public async Task In_setup_mode_the_extension_api_answers_503()
    {
        await using var f = new SetupFixture();
        var c = f.Anonymous();
        var r = await c.GetAsync("/api/ext/repo?repositoryId=11111111-1111-1111-1111-111111111111");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.StatusCode);
    }
}
