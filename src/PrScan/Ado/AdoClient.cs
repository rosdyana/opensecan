using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Ado;

public sealed class AdoClient : IAdoClient
{
    internal static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly HttpClient _http;
    private readonly AdoOptions _o;
    private readonly Uri _base;

    /// <summary>
    /// The HttpClient must come from <see cref="CreateHttpClient"/>: that is where redirects are turned off and the
    /// PAT is attached, so it can only ever be sent to the collection host.
    /// </summary>
    public AdoClient(HttpClient http, IOptions<PrScanOptions> options)
    {
        _http = http;
        _o = options.Value.Ado;
        _base = new Uri(_o.CollectionUrl.TrimEnd('/') + "/");
    }

    public static HttpClient CreateHttpClient(AdoOptions o, HttpMessageHandler? inner = null)
    {
        var handler = inner ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
        var collection = new Uri(o.CollectionUrl.TrimEnd('/') + "/");
        var http = new HttpClient(new HostGuardHandler(collection, handler), disposeHandler: true)
        {
            BaseAddress = collection,
            Timeout = TimeSpan.FromSeconds(60),
        };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Basic",
            Convert.ToBase64String(Encoding.UTF8.GetBytes(":" + o.Pat)));
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return http;
    }

    /// <summary>
    /// A client for calls made with a signed-in person's own token (the extension API): same host guard and no redirects, but no
    /// default credentials, a 10 s timeout, and the caller sets the Authorization header on each request.
    /// </summary>
    public static HttpClient CreateUserHttpClient(AdoOptions o, HttpMessageHandler? inner = null)
    {
        var handler = inner ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
        var collection = new Uri(o.CollectionUrl.TrimEnd('/') + "/");
        var http = new HttpClient(new HostGuardHandler(collection, handler), disposeHandler: true)
        {
            BaseAddress = collection,
            Timeout = TimeSpan.FromSeconds(10),
        };
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        return http;
    }

    // ---- reads -------------------------------------------------------------------------------------------------

    public async Task<AdoIdentity> GetSelfAsync(CancellationToken ct)
    {
        var d = await SendAsync<AdoConnectionData>(HttpMethod.Get, "_apis/connectionData", null, idempotent: true, ct, versioned: false);
        return d?.AuthenticatedUser ?? throw new AdoException("Azure DevOps did not return the account identity");
    }

    public async Task<List<AdoRepoRef>> ListRepositoriesAsync(CancellationToken ct) =>
        (await SendAsync<AdoList<AdoRepoRef>>(HttpMethod.Get, "_apis/git/repositories", null, true, ct))?.Value ?? [];

    public async Task<AdoPullRequest?> GetPullRequestAsync(string repoId, int prId, CancellationToken ct)
    {
        try { return await SendAsync<AdoPullRequest>(HttpMethod.Get, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}", null, true, ct); }
        catch (AdoException e) when (e.StatusCode == 404) { return null; }
    }

    public async Task<List<AdoPullRequest>> ListActivePullRequestsAsync(string repoId, CancellationToken ct) =>
        (await SendAsync<AdoList<AdoPullRequest>>(HttpMethod.Get,
            $"_apis/git/repositories/{Seg(repoId)}/pullrequests?searchCriteria.status=active&$top=500", null, true, ct))?.Value ?? [];

    public async Task<List<AdoIteration>> ListIterationsAsync(string repoId, int prId, CancellationToken ct) =>
        (await SendAsync<AdoList<AdoIteration>>(HttpMethod.Get, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/iterations", null, true, ct))?.Value ?? [];

    public async Task<List<AdoChange>> GetIterationChangesAsync(string repoId, int prId, int iterationId, CancellationToken ct)
    {
        List<AdoChange> all = [];
        // changes are paged; compareTo=0 compares against the target branch base.
        for (var skip = 0; ; skip += 2000)
        {
            var page = await SendAsync<ChangesPage>(HttpMethod.Get,
                $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/iterations/{iterationId}/changes?$top=2000&$skip={skip}&$compareTo=0", null, true, ct);
            var items = page?.ChangeEntries ?? [];
            all.AddRange(items);
            if (items.Count < 2000) return all;
        }
    }

    private sealed record ChangesPage(List<AdoChange>? ChangeEntries);

    public async Task<List<AdoThread>> ListThreadsAsync(string repoId, int prId, CancellationToken ct) =>
        (await SendAsync<AdoList<AdoThread>>(HttpMethod.Get, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/threads", null, true, ct))?.Value ?? [];

    // ---- writes ------------------------------------------------------------------------------------------------

    public async Task<AdoThread> CreateThreadAsync(string repoId, int prId, string content, NewThreadPosition? position,
        IReadOnlyDictionary<string, string> properties, string status, CancellationToken ct)
    {
        var props = properties.ToDictionary(kv => kv.Key, kv => (object)new Dictionary<string, string>
            { ["$type"] = "System.String", ["$value"] = kv.Value });
        object body = new Dictionary<string, object?>
        {
            ["comments"] = new[] { new { parentCommentId = 0, content, commentType = 1 } },
            ["status"] = status,
            ["properties"] = props,
            ["threadContext"] = position is null ? null : new
            {
                filePath = position.FilePath,
                rightFileStart = new { line = position.Line, offset = 1 },
                rightFileEnd = new { line = position.Line, offset = 1 },
            },
            ["pullRequestThreadContext"] = position is null ? null : new
            {
                changeTrackingId = position.ChangeTrackingId,
                iterationContext = new { firstComparingIteration = 1, secondComparingIteration = position.Iteration },
            },
        };
        // POST is not retried: after a timeout the caller lists threads before creating again.
        return (await SendAsync<AdoThread>(HttpMethod.Post, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/threads", body, false, ct))
            ?? throw new AdoException("Azure DevOps returned no thread");
    }

    // POST is not retried: after a timeout the caller looks for the reply's marker before posting again.
    public Task AddCommentAsync(string repoId, int prId, int threadId, string content, CancellationToken ct) =>
        SendAsync<object>(HttpMethod.Post, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/threads/{threadId}/comments",
            new { content, parentCommentId = 1, commentType = 1 }, false, ct);

    public Task SetThreadStatusAsync(string repoId, int prId, int threadId, string status, CancellationToken ct) =>
        SendAsync<object>(new HttpMethod("PATCH"), $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/threads/{threadId}", new { status }, true, ct);

    public Task UpdateCommentAsync(string repoId, int prId, int threadId, int commentId, string content, CancellationToken ct) =>
        SendAsync<object>(new HttpMethod("PATCH"), $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/threads/{threadId}/comments/{commentId}", new { content }, true, ct);

    public Task SetStatusAsync(string repoId, int prId, string state, string description, string targetUrl, int? iterationId, CancellationToken ct) =>
        // A status POST replaces the previous one of the same context, so repeating it is harmless.
        SendAsync<object>(HttpMethod.Post, $"_apis/git/repositories/{Seg(repoId)}/pullrequests/{prId}/statuses", new
        {
            state,
            description,
            targetUrl,
            iterationId,
            context = new { genre = "prscan", name = "ai-scan" },
        }, true, ct);

    // ---- plumbing ----------------------------------------------------------------------------------------------

    private static string Seg(string s) => Uri.EscapeDataString(s);

    private async Task<T?> SendAsync<T>(HttpMethod method, string path, object? body, bool idempotent, CancellationToken ct, bool versioned = true)
    {
        var url = path + (versioned ? (path.Contains('?') ? "&" : "?") + "api-version=" + Uri.EscapeDataString(_o.ApiVersion) : "");
        var attempts = idempotent ? 4 : 1;
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                using var req = new HttpRequestMessage(method, url);
                if (body is not null) req.Content = new StringContent(JsonSerializer.Serialize(body, Json), Encoding.UTF8, "application/json");
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct);
                var code = (int)resp.StatusCode;
                if (code is >= 300 and < 400) throw new AdoException("Azure DevOps answered with a redirect, which is not followed", code);
                if (code == 429 || code >= 500)
                {
                    if (attempt < attempts) { await BackoffAsync(attempt, resp, ct); continue; }
                    throw new AdoException($"Azure DevOps error {code}", code, transient: true);
                }
                if (code >= 400) throw new AdoException($"Azure DevOps rejected the request ({code})", code);
                var text = await resp.Content.ReadAsStringAsync(ct);
                if (typeof(T) == typeof(object) || string.IsNullOrWhiteSpace(text)) return default;
                // Servers that sign us out answer 200 with an HTML login page.
                if (!text.TrimStart().StartsWith('{')) throw new AdoException("Azure DevOps returned something other than JSON (bad token?)", code);
                return JsonSerializer.Deserialize<T>(text, Json);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested)
            {
                if (attempt < attempts) { await BackoffAsync(attempt, null, ct); continue; }
                throw new AdoException("could not reach Azure DevOps", null, transient: true);
            }
            catch (JsonException)
            {
                throw new AdoException("Azure DevOps returned an unexpected response");
            }
        }
    }

    private async Task BackoffAsync(int attempt, HttpResponseMessage? resp, CancellationToken ct)
    {
        var delay = TimeSpan.FromMilliseconds(_o.RetryBaseDelayMs * Math.Pow(2, attempt - 1));
        if (resp?.Headers.RetryAfter?.Delta is { } ra && ra < TimeSpan.FromSeconds(30)) delay = ra;
        await Task.Delay(delay, ct);
    }

    /// <summary>Refuses any request that is not for the collection host, so the PAT cannot go elsewhere.</summary>
    internal sealed class HostGuardHandler(Uri collection, HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var u = request.RequestUri;
            if (u is null || !u.IsAbsoluteUri || u.Scheme != collection.Scheme || u.Host != collection.Host || u.Port != collection.Port)
                throw new AdoException("request is not for the collection host");
            return base.SendAsync(request, ct);
        }
    }
}
