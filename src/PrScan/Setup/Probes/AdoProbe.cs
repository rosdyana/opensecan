using System.Net;
using System.Text.Json;
using PrScan.Ado;
using PrScan.Options;

namespace PrScan.Setup.Probes;

/// <summary>Test connection for Azure DevOps: reads the bot's identity and lists repositories.</summary>
public sealed class AdoProbe(Func<HttpMessageHandler>? innerHandler = null)
{
    // What the app uses: PR reads and changed files (Code read), PR status (Code status), PR comment threads (Pull request threads).
    private const string Scopes = "needs Code read, Code status, Pull request threads";

    public async Task<ProbeResult> TestAsync(string collectionUrl, string pat, CancellationToken ct)
    {
        if (!Uri.TryCreate((collectionUrl ?? "").Trim(), UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps)
            return ProbeCommon.Fail("The collection URL must be an absolute https URL.");
        if (u.UserInfo.Length > 0) return ProbeCommon.Fail("The collection URL must not contain credentials.");
        if (string.IsNullOrWhiteSpace(pat)) return ProbeCommon.Fail("The PAT is required.");

        var o = new AdoOptions { CollectionUrl = u.GetLeftPart(UriPartial.Path), Pat = pat.Trim() };
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(ProbeCommon.Timeout);
            // Same client as the app: host guard, Basic auth with the PAT, no redirects, no cookies.
            using var http = AdoClient.CreateHttpClient(o, innerHandler?.Invoke() ?? ProbeCommon.NewHandler());
            http.Timeout = ProbeCommon.Timeout;
            http.MaxResponseContentBufferSize = ProbeCommon.MaxResponseBytes;

            var self = await GetAsync<AdoConnectionData>(http, "_apis/connectionData", cts.Token);
            if (self.Fail is not null) return self.Fail;
            var who = self.Value?.AuthenticatedUser?.DisplayName;
            if (string.IsNullOrWhiteSpace(who)) return ProbeCommon.Fail("Azure DevOps did not return the account identity. Check the collection URL.");

            var repos = await GetAsync<AdoList<AdoRepoRef>>(http, $"_apis/git/repositories?api-version={Uri.EscapeDataString(o.ApiVersion)}", cts.Token);
            if (repos.Fail is not null) return repos.Fail;
            var names = (repos.Value?.Value ?? [])
                .Select(r => (r.Project?.Name is { Length: > 0 } p ? p + "/" : "") + r.Name)
                .Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();
            return new ProbeResult(true, $"Signed in as {who}; {names.Count} repositories", names.Take(ProbeCommon.MaxListed).ToList());
        }
        catch (ResponseTooLargeException) { return ProbeCommon.Fail("The test failed: the server's answer was too large."); }
        catch (Exception ex)
        {
            return ProbeCommon.Fail("The test failed: " + ProbeCommon.DescribeFailure(ex, ct.IsCancellationRequested));
        }
    }

    private static async Task<(T? Value, ProbeResult? Fail)> GetAsync<T>(HttpClient http, string path, CancellationToken ct) where T : class
    {
        using var resp = await http.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, ct);
        var code = resp.StatusCode;
        if (code == HttpStatusCode.Unauthorized) return (null, ProbeCommon.Fail("The PAT was refused."));
        if (code == HttpStatusCode.Forbidden) return (null, ProbeCommon.Fail($"The PAT lacks permission ({Scopes})."));
        if ((int)code is >= 300 and < 400) return (null, ProbeCommon.Fail("The server answered with a redirect, which is not followed. Check the collection URL."));
        if (code == HttpStatusCode.NotFound) return (null, ProbeCommon.Fail("Azure DevOps answered 404. Check the collection URL (for example https://server/tfs/DefaultCollection)."));
        if (!resp.IsSuccessStatusCode) return (null, ProbeCommon.Fail($"Azure DevOps answered {(int)code}."));
        var text = await ProbeCommon.ReadLimitedAsync(resp.Content, ct);
        // A refused PAT can also come back as an HTML sign-in page with status 200.
        if (!text.TrimStart().StartsWith('{')) return (null, ProbeCommon.Fail("Azure DevOps returned something other than JSON. The PAT may be refused, or the URL is not a collection."));
        try { return (JsonSerializer.Deserialize<T>(text, AdoClient.Json), null); }
        catch (JsonException) { return (null, ProbeCommon.Fail("Azure DevOps returned an unexpected response.")); }
    }
}
