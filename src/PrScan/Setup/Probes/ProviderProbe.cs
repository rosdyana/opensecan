using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Anthropic;
using Anthropic.Foundry;
using Anthropic.Models.Messages;
using Anthropic.Models.Models;
using PrScan.Options;

namespace PrScan.Setup.Probes;

/// <summary>Test connection for an AI provider: lists the available models, or checks entered model names with a one-token call.</summary>
public sealed class ProviderProbe
{
    private static readonly Regex ResourceName = new("^[A-Za-z0-9][A-Za-z0-9-]{0,62}[A-Za-z0-9]$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
    private const string TooLarge = "the model server's answer was too large";

    public async Task<ProbeResult> TestAsync(ProviderOptions o, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(ProbeCommon.Timeout);
            return o?.Type switch
            {
                "OpenAI" => await TestOpenAiAsync(o, cts.Token, ct),
                "Foundry" => await TestFoundryAsync(o, cts.Token, ct),
                _ => ProbeCommon.Fail("The provider type must be Foundry or OpenAI."),
            };
        }
        catch (Exception ex)
        {
            return ProbeCommon.Fail("The test failed: " + ProbeCommon.DescribeFailure(ex, ct.IsCancellationRequested));
        }
    }

    // ---- OpenAI-compatible ----

    private static async Task<ProbeResult> TestOpenAiAsync(ProviderOptions o, CancellationToken ct, CancellationToken outer)
    {
        if (!Uri.TryCreate(o.BaseUrl?.Trim(), UriKind.Absolute, out var bu) || bu.Scheme is not ("http" or "https"))
            return ProbeCommon.Fail("The base URL is required and must be an absolute http or https URL (usually ending in /v1).");
        if (bu.UserInfo.Length > 0) return ProbeCommon.Fail("The base URL must not contain credentials.");
        if (bu.Scheme == Uri.UriSchemeHttp && !o.AllowInsecureHttp && !bu.IsLoopback)
            return ProbeCommon.Fail("The base URL must be https. Plain http is only allowed for localhost, or when \"allow insecure http\" is on.");

        var root = o.BaseUrl!.Trim().TrimEnd('/');
        using var http = new HttpClient(ProbeCommon.NewHandler())
        {
            Timeout = ProbeCommon.Timeout,
            MaxResponseContentBufferSize = ProbeCommon.MaxResponseBytes,
        };
        if (!string.IsNullOrEmpty(o.ApiKey)) http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", o.ApiKey);

        try
        {
            using var resp = await http.GetAsync(root + "/models", HttpCompletionOption.ResponseHeadersRead, ct);
            var code = resp.StatusCode;
            if (ProbeCommon.IsAuth(code)) return ProbeCommon.Fail("The API key was refused by the server.");
            if (code is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
            {
                if (string.IsNullOrWhiteSpace(o.Model))
                    return ProbeCommon.Fail("The server does not list its models. Type a model name and test again.");
                return await ChatFallbackAsync(http, root, o.Model.Trim(), ct);
            }
            if ((int)code is >= 300 and < 400) return ProbeCommon.Fail("The server answered with a redirect, which is not followed. Check the base URL.");
            if (!resp.IsSuccessStatusCode) return ProbeCommon.Fail($"The server answered {(int)code} for the model list.");

            var text = await ProbeCommon.ReadLimitedAsync(resp.Content, ct);
            List<string> ids = [];
            try
            {
                if (JsonNode.Parse(text)?["data"] is JsonArray data)
                    foreach (var item in data)
                        if (item?["id"] is JsonValue v && v.TryGetValue<string>(out var id) && !string.IsNullOrWhiteSpace(id)) ids.Add(id);
            }
            catch (JsonException) { return ProbeCommon.Fail("The server's model list was not valid JSON. Check that the base URL points at the API (usually ending in /v1)."); }
            if (ids.Count == 0) return ProbeCommon.Fail("The server answered, but its model list is empty or not in the expected format.");
            var sorted = ids.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).Take(1000).ToList();
            return new ProbeResult(true, $"Connected. {sorted.Count} models available.", sorted);
        }
        catch (ResponseTooLargeException) { return ProbeCommon.Fail("The test failed: " + TooLarge + "."); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or OperationCanceledException && !outer.IsCancellationRequested)
        {
            return ProbeCommon.Fail("The test failed: " + ProbeCommon.DescribeFailure(ex, false));
        }
    }

    private static async Task<ProbeResult> ChatFallbackAsync(HttpClient http, string root, string model, CancellationToken ct)
    {
        var body = new JsonObject
        {
            ["model"] = model,
            ["messages"] = new JsonArray(new JsonObject { ["role"] = "user", ["content"] = "ping" }),
            ["max_tokens"] = 1,
            ["stream"] = false,
        };
        using var req = new HttpRequestMessage(HttpMethod.Post, root + "/chat/completions")
        {
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
        if (ProbeCommon.IsAuth(resp.StatusCode)) return ProbeCommon.Fail("The API key was refused by the server.");
        if (!resp.IsSuccessStatusCode)
            return ProbeCommon.Fail($"The server does not list models, and a test call with model \"{model}\" was answered {(int)resp.StatusCode}.");
        await ProbeCommon.ReadLimitedAsync(resp.Content, ct);
        return new ProbeResult(true, $"The server does not list models; a test call with \"{model}\" worked.", [model]);
    }

    // ---- Foundry (Anthropic SDK) ----

    private static async Task<ProbeResult> TestFoundryAsync(ProviderOptions o, CancellationToken ct, CancellationToken outer)
    {
        if (string.IsNullOrWhiteSpace(o.ApiKey)) return ProbeCommon.Fail("The API key is required.");
        var hasBase = !string.IsNullOrWhiteSpace(o.BaseUrl);
        if (hasBase)
        {
            if (!Uri.TryCreate(o.BaseUrl!.Trim(), UriKind.Absolute, out var bu) || bu.Scheme is not ("http" or "https"))
                return ProbeCommon.Fail("The base URL must be an absolute https URL.");
            if (bu.UserInfo.Length > 0) return ProbeCommon.Fail("The base URL must not contain credentials.");
            // The key travels in a header: https only. Loopback http is accepted so the probe can be tested against a local fake.
            if (bu.Scheme != Uri.UriSchemeHttps && !bu.IsLoopback) return ProbeCommon.Fail("The base URL must be https for Foundry.");
        }
        else
        {
            if (string.IsNullOrWhiteSpace(o.Resource)) return ProbeCommon.Fail("The Foundry resource name is required.");
            if (!ResourceName.IsMatch(o.Resource.Trim()))
                return ProbeCommon.Fail("The resource name looks wrong. Use only the name (letters, digits and hyphens, 2 to 64 characters), not a URL.");
        }

        var creds = new AnthropicFoundryApiKeyCredentials(o.ApiKey, string.IsNullOrWhiteSpace(o.Resource) ? "resource" : o.Resource.Trim());
        // No SDK retries: each failure is reported at once. The 20 s limit also bounds each call.
        AnthropicClient client = hasBase
            ? new AnthropicFoundryClient(creds) { BaseUrl = o.BaseUrl!.Trim(), MaxRetries = 0, Timeout = ProbeCommon.Timeout }
            : new AnthropicFoundryClient(creds) { MaxRetries = 0, Timeout = ProbeCommon.Timeout };
        using var _ = client as IDisposable;

        var names = (o.Model ?? "").Split([',', ';', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.Ordinal).Take(20).ToList();

        try
        {
            var page = await client.Models.List(new ModelListParams { Limit = 1000 }, ct);
            var ids = page.Items.Select(m => m.ID).Where(s => !string.IsNullOrWhiteSpace(s)).Distinct(StringComparer.Ordinal)
                .Order(StringComparer.Ordinal).Take(1000).ToList();
            if (ids.Count > 0) return new ProbeResult(true, $"Connected. {ids.Count} models available.", ids);
            // An empty list is treated like "not offered": fall through to the name check.
        }
        catch (Exception ex) when (!outer.IsCancellationRequested)
        {
            if (StatusOf(ex) is { } st && ProbeCommon.IsAuth(st)) return ProbeCommon.Fail("The API key was refused.");
            if (StatusOf(ex) is null) return ProbeCommon.Fail("The test failed: " + ProbeCommon.DescribeFailure(ex, false));
            // Any other HTTP answer (404, 405, ...): listing is not offered here.
        }

        if (names.Count == 0)
            return ProbeCommon.Fail("This resource does not list its models. Type the model or deployment names (comma separated) and test again.");

        List<string> ok = [], bad = [];
        foreach (var name in names)
        {
            try
            {
                await client.Messages.Create(new MessageCreateParams
                {
                    Model = name,
                    MaxTokens = 1,
                    Messages = [new UserMessageParam { Content = "ping" }],
                }, ct);
                ok.Add(name);
            }
            catch (Exception ex) when (!outer.IsCancellationRequested)
            {
                if (StatusOf(ex) is { } st)
                {
                    if (ProbeCommon.IsAuth(st)) return ProbeCommon.Fail("The API key was refused.");
                    bad.Add(name);
                }
                else return ProbeCommon.Fail("The test failed: " + ProbeCommon.DescribeFailure(ex, false));
            }
        }
        ok.Sort(StringComparer.Ordinal);
        if (ok.Count == 0) return ProbeCommon.Fail("The resource does not list models, and none of the entered names worked: " + string.Join(", ", bad) + ".");
        var msg = "The resource does not list models; a test call worked for: " + string.Join(", ", ok) + "."
            + (bad.Count > 0 ? " It failed for: " + string.Join(", ", bad) + "." : "");
        return new ProbeResult(true, msg, ok);
    }

    /// <summary>HTTP status of an SDK failure, or null when the failure is not an HTTP answer (network, TLS, timeout).</summary>
    private static HttpStatusCode? StatusOf(Exception ex)
    {
        for (var e = ex; e is not null; e = e.InnerException)
            if (e is Anthropic.Exceptions.AnthropicApiException api) return api.StatusCode;
        return null;
    }
}
