using PrScan.Setup;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using PrScan.Options;
using PrScan.Setup.Probes;

namespace PrScan.Tests;

public sealed class ProbeTests
{
    private const string Key = "sk-SECRET-KEY-123";
    private const string Pat = "PAT-SECRET-456";

    /// <summary>Scriptable loopback server: the handler answers each request.</summary>
    private sealed class Script(Func<HttpContext, string, Task> handler) : LoopbackServer
    {
        public static Task<Script> Start(Func<HttpContext, string, Task> h) => new Script(h).StartAsync<Script>();
        protected override Task HandleAsync(HttpContext ctx, string body) => handler(ctx, body);
        public Task Reply(HttpContext ctx, object o, int status = 200) => Json(ctx, o, status);
    }

    private static ProviderOptions OA(string url, string model = "") => new() { Type = "OpenAI", BaseUrl = url, ApiKey = Key, Model = model };
    private static ProviderOptions Fo(string url, string model = "") => new() { Type = "Foundry", BaseUrl = url, ApiKey = Key, Resource = "res", Model = model };
    private static readonly SetupProbes Probes = new();

    private static void NoSecrets(ProbeResult r)
    {
        Assert.DoesNotContain(Key, r.Message);
        Assert.DoesNotContain(Pat, r.Message);
        Assert.DoesNotContain(Key, string.Join(",", r.Models));
    }

    [Fact]
    public async Task OpenAi_models_list_is_sorted_and_uses_the_bearer_key()
    {
        await using var s = await Script.Start((ctx, _) => ctx.Response.WriteAsync("""{"data":[{"id":"zeta"},{"id":"alpha"},{"id":"alpha"},{"object":"x"}]}"""));
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1"), default);
        Assert.True(r.Ok, r.Message);
        Assert.Equal(["alpha", "zeta"], r.Models);
        var req = Assert.Single(s.Snapshot());
        Assert.Equal("/v1/models", req.Path);
        Assert.Equal("Bearer " + Key, req.Auth);
        NoSecrets(r);
    }

    [Theory]
    [InlineData(401)] [InlineData(403)]
    public async Task OpenAi_refused_key_is_a_clear_message(int status)
    {
        await using var s = await Script.Start((ctx, _) => { ctx.Response.StatusCode = status; return ctx.Response.WriteAsync("bad key " + Key); });
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1", "m"), default);
        Assert.False(r.Ok);
        Assert.Contains("API key was refused", r.Message);
        Assert.Single(s.Snapshot()); // no fallback after an auth error
        NoSecrets(r);
    }

    [Fact]
    public async Task OpenAi_models_404_falls_back_to_a_one_token_chat_call()
    {
        await using var s = await Script.Start((ctx, _) => ctx.Request.Path.Value!.EndsWith("/models")
            ? s0(ctx, 404) : ctx.Response.WriteAsync("""{"choices":[{"message":{"content":"o"}}]}"""));
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1", "my-model"), default);
        Assert.True(r.Ok, r.Message);
        Assert.Equal(["my-model"], r.Models);
        var chat = s.Snapshot().Single(q => q.Path.EndsWith("/chat/completions"));
        using var doc = JsonDocument.Parse(chat.Body);
        Assert.Equal(1, doc.RootElement.GetProperty("max_tokens").GetInt32());
        Assert.Equal("my-model", doc.RootElement.GetProperty("model").GetString());

        static Task s0(HttpContext c, int code) { c.Response.StatusCode = code; return Task.CompletedTask; }
    }

    [Fact]
    public async Task OpenAi_models_404_without_a_model_name_asks_for_one()
    {
        await using var s = await Script.Start((ctx, _) => { ctx.Response.StatusCode = 404; return Task.CompletedTask; });
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1"), default);
        Assert.False(r.Ok);
        Assert.Contains("model name", r.Message);
        Assert.Single(s.Snapshot());
    }

    [Fact]
    public async Task OpenAi_oversize_answer_is_refused()
    {
        await using var s = await Script.Start(async (ctx, _) =>
        {
            ctx.Response.ContentType = "application/json";
            var chunk = new string('a', 1024 * 1024);
            await ctx.Response.WriteAsync("{\"data\":[{\"id\":\"");
            for (var i = 0; i < 9; i++) await ctx.Response.WriteAsync(chunk);
            await ctx.Response.WriteAsync("\"}]}");
        });
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1"), default);
        Assert.False(r.Ok);
        Assert.Contains("too large", r.Message);
        NoSecrets(r);
    }

    [Fact]
    public async Task OpenAi_redirect_is_not_followed()
    {
        await using var other = await Script.Start((ctx, _) => ctx.Response.WriteAsync("""{"data":[{"id":"x"}]}"""));
        await using var s = await Script.Start((ctx, _) => { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = other.Url + "/v1/models"; return Task.CompletedTask; });
        var r = await Probes.TestProviderAsync(OA(s.Url + "/v1"), default);
        Assert.False(r.Ok);
        Assert.Contains("redirect", r.Message);
        Assert.Empty(other.Snapshot());
    }

    [Theory]
    [InlineData("http://models.example.com/v1")]
    [InlineData("https://user:pw@models.example.com/v1")]
    [InlineData("not a url")]
    [InlineData("")]
    [InlineData("ftp://models.example.com/v1")]
    public async Task OpenAi_bad_input_is_refused_without_a_request(string url)
    {
        var r = await Probes.TestProviderAsync(OA(url), default);
        Assert.False(r.Ok);
        Assert.NotEmpty(r.Message);
        NoSecrets(r);
    }

    [Fact]
    public async Task OpenAi_insecure_http_needs_the_switch_or_loopback()
    {
        // Not loopback, switch off: refused before any connection. With the switch on the probe tries to connect (and fails to resolve).
        var off = await Probes.TestProviderAsync(OA("http://models.invalid/v1"), default);
        Assert.Contains("https", off.Message);
        var on = await Probes.TestProviderAsync(new ProviderOptions { Type = "OpenAI", BaseUrl = "http://models.invalid/v1", ApiKey = Key, AllowInsecureHttp = true }, default);
        Assert.False(on.Ok);
        Assert.DoesNotContain("must be https", on.Message);
        NoSecrets(on);
    }

    [Fact]
    public async Task OpenAi_connection_refused_is_a_short_message()
    {
        int port;
        await using (var gone = await Script.Start((_, _) => Task.CompletedTask)) port = new Uri(gone.Url).Port;
        var r = await Probes.TestProviderAsync(OA($"http://127.0.0.1:{port}/v1"), default);
        Assert.False(r.Ok);
        Assert.Contains("refused", r.Message);
        NoSecrets(r);
    }

    [Fact]
    public async Task Unknown_type_is_refused()
    {
        var r = await Probes.TestProviderAsync(new ProviderOptions { Type = "Other" }, default);
        Assert.False(r.Ok);
    }

    // ---- Foundry ----

    [Fact]
    public async Task Foundry_lists_models_through_the_sdk()
    {
        await using var s = await Script.Start((ctx, _) => ctx.Response.WriteAsync(
            """{"data":[{"type":"model","id":"claude-b","display_name":"B","created_at":"2025-01-01T00:00:00Z"},{"type":"model","id":"claude-a","display_name":"A","created_at":"2025-01-01T00:00:00Z"}],"has_more":false,"first_id":"claude-b","last_id":"claude-a"}"""));
        var r = await Probes.TestProviderAsync(Fo(s.Url), default);
        Assert.True(r.Ok, r.Message);
        Assert.Equal(["claude-a", "claude-b"], r.Models);
        var req = Assert.Single(s.Snapshot());
        Assert.StartsWith("/v1/models", req.Path);
        Assert.Equal(Key, req.ApiKey);
        NoSecrets(r);
    }

    [Theory]
    [InlineData(401)] [InlineData(403)]
    public async Task Foundry_refused_key_is_a_clear_message(int status)
    {
        await using var s = await Script.Start((ctx, _) => s0(ctx, status));
        var r = await Probes.TestProviderAsync(Fo(s.Url, "claude-x"), default);
        Assert.False(r.Ok);
        Assert.Contains("API key was refused", r.Message);
        Assert.Single(s.Snapshot());
        NoSecrets(r);

        static Task s0(HttpContext c, int code) { c.Response.StatusCode = code; return c.Response.WriteAsync("""{"type":"error","error":{"type":"authentication_error","message":"nope"}}"""); }
    }

    [Fact]
    public async Task Foundry_without_listing_tests_each_entered_name()
    {
        await using var s = await Script.Start(async (ctx, body) =>
        {
            if (ctx.Request.Path.Value!.StartsWith("/v1/models")) { ctx.Response.StatusCode = 404; await ctx.Response.WriteAsync("""{"type":"error","error":{"type":"not_found_error","message":"x"}}"""); return; }
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.GetProperty("model").GetString() == "bad")
            {
                ctx.Response.StatusCode = 404;
                await ctx.Response.WriteAsync("""{"type":"error","error":{"type":"not_found_error","message":"no such deployment"}}""");
                return;
            }
            ctx.Response.ContentType = "application/json";
            await ctx.Response.WriteAsync("""{"id":"m1","type":"message","role":"assistant","model":"x","content":[{"type":"text","text":"o"}],"stop_reason":"max_tokens","usage":{"input_tokens":1,"output_tokens":1}}""");
        });
        var r = await Probes.TestProviderAsync(Fo(s.Url, "claude-z, bad ,claude-a"), default);
        Assert.True(r.Ok, r.Message);
        Assert.Equal(["claude-a", "claude-z"], r.Models);
        Assert.Contains("bad", r.Message);
        var calls = s.Snapshot().Where(q => q.Path.StartsWith("/v1/messages")).ToList();
        Assert.Equal(3, calls.Count);
        Assert.All(calls, c => Assert.Equal(1, JsonDocument.Parse(c.Body).RootElement.GetProperty("max_tokens").GetInt32()));
        NoSecrets(r);
    }

    [Fact]
    public async Task Foundry_without_listing_and_without_names_asks_for_names()
    {
        await using var s = await Script.Start((ctx, _) => { ctx.Response.StatusCode = 404; return ctx.Response.WriteAsync("{}"); });
        var r = await Probes.TestProviderAsync(Fo(s.Url), default);
        Assert.False(r.Ok);
        Assert.Contains("names", r.Message);
    }

    [Fact]
    public async Task Foundry_connection_refused_is_a_short_message()
    {
        int port;
        await using (var gone = await Script.Start((_, _) => Task.CompletedTask)) port = new Uri(gone.Url).Port;
        var r = await Probes.TestProviderAsync(Fo($"http://127.0.0.1:{port}"), default);
        Assert.False(r.Ok);
        Assert.DoesNotContain("/v1/models", r.Message);
        NoSecrets(r);
    }

    [Theory]
    [InlineData(null, "https://res.services.ai.azure.com")]   // a URL is not a resource name
    [InlineData(null, "")]
    [InlineData(null, "-bad-")]
    [InlineData(null, "a")]
    [InlineData(null, "has space")]
    [InlineData("http://evil.example.com", "res")]            // http on a non-loopback host
    [InlineData("https://u:p@x.example.com", "res")]
    public async Task Foundry_bad_input_is_refused_without_a_request(string? baseUrl, string resource)
    {
        var o = new ProviderOptions { Type = "Foundry", ApiKey = Key, BaseUrl = baseUrl, Resource = resource };
        var r = await Probes.TestProviderAsync(o, default);
        Assert.False(r.Ok);
        Assert.NotEmpty(r.Message);
        NoSecrets(r);
    }

    [Fact]
    public async Task Foundry_needs_a_key()
    {
        var r = await Probes.TestProviderAsync(new ProviderOptions { Type = "Foundry", Resource = "res", ApiKey = "" }, default);
        Assert.False(r.Ok);
        Assert.Contains("API key", r.Message);
    }

    // ---- Azure DevOps ----

    private const string Collection = "https://ado.example.com/tfs/DefaultCollection";

    /// <summary>Sends every request of the probe to a loopback fake, keeping the https URL the host guard checked.</summary>
    private sealed class ToLoopback(string baseUrl) : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var pq = request.RequestUri!.PathAndQuery;
            Assert.StartsWith("/tfs/DefaultCollection/", pq); // the probe stays under the collection path
            request.RequestUri = new Uri(baseUrl + pq["/tfs/DefaultCollection".Length..]);
            return base.SendAsync(request, ct);
        }
    }

    [Fact]
    public async Task Ado_lists_repositories_for_the_bot()
    {
        await using var ado = await FakeAdo.CreateAsync();
        ado.Project = "Proj";
        var r = await new AdoProbe(() => new ToLoopback(ado.Url)).TestAsync(Collection, Pat, default);
        Assert.True(r.Ok, r.Message);
        Assert.Equal("Signed in as Scan Bot; 1 repositories", r.Message);
        Assert.Equal(["Proj/repo"], r.Models);
        var reqs = ado.Snapshot();
        Assert.Contains(reqs, q => q.Path == "/_apis/connectionData");
        Assert.Contains(reqs, q => q.Path.StartsWith("/_apis/git/repositories?api-version=7.1"));
        Assert.All(reqs, q => Assert.Equal("Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(":" + Pat)), q.Auth));
        NoSecrets(r);
    }

    [Theory]
    [InlineData(401, "PAT was refused")]
    [InlineData(403, "Code read, Code status, Pull request threads")]
    [InlineData(404, "404")]
    public async Task Ado_error_answers_have_clear_messages(int status, string expected)
    {
        await using var ado = await FakeAdo.CreateAsync();
        ado.Intercept = ctx => { ctx.Response.StatusCode = status; ctx.Response.WriteAsync("echo " + Pat).Wait(); return true; };
        var r = await new AdoProbe(() => new ToLoopback(ado.Url)).TestAsync(Collection, Pat, default);
        Assert.False(r.Ok);
        Assert.Contains(expected, r.Message);
        NoSecrets(r);
    }

    [Fact]
    public async Task Ado_html_sign_in_page_is_not_a_success()
    {
        await using var ado = await FakeAdo.CreateAsync();
        ado.Intercept = ctx => { ctx.Response.WriteAsync("<html>sign in</html>").Wait(); return true; };
        var r = await new AdoProbe(() => new ToLoopback(ado.Url)).TestAsync(Collection, Pat, default);
        Assert.False(r.Ok);
        Assert.Contains("PAT", r.Message);
    }

    [Fact]
    public async Task Ado_plain_http_url_is_refused_without_a_request()
    {
        await using var ado = await FakeAdo.CreateAsync();
        var r = await Probes.TestAdoAsync(ado.Url, Pat, default);
        Assert.False(r.Ok);
        Assert.Contains("https", r.Message);
        Assert.Empty(ado.Snapshot());
    }

    [Fact]
    public async Task Ado_unreachable_host_is_a_short_message()
    {
        var r = await Probes.TestAdoAsync("https://ado.invalid/tfs/Default", Pat, default);
        Assert.False(r.Ok);
        Assert.StartsWith("The test failed:", r.Message);
        NoSecrets(r);
    }

    [Theory]
    [InlineData("https://user:pw@ado.example.com/tfs/Default")]
    [InlineData("ftp://ado.example.com/x")]
    [InlineData("nonsense")]
    public async Task Ado_bad_url_is_refused(string url)
    {
        var r = await Probes.TestAdoAsync(url, Pat, default);
        Assert.False(r.Ok);
        NoSecrets(r);
    }

    [Fact]
    public async Task Ado_needs_a_pat()
    {
        var r = await Probes.TestAdoAsync("https://ado.example.com/tfs/Default", " ", default);
        Assert.False(r.Ok);
    }
}
