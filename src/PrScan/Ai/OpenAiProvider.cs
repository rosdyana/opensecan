using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PrScan.Options;

namespace PrScan.Ai;

/// <summary>Any server that speaks {BaseUrl}/chat/completions with tool calls (for example the internal Strata server).</summary>
public sealed class OpenAiProvider : ILlmProvider, IDisposable
{
    private readonly HttpClient _http;
    private readonly ProviderOptions _o;
    private readonly Uri _endpoint;

    public OpenAiProvider(string name, ProviderOptions o, HttpMessageHandler? handler = null)
    {
        Name = name;
        _o = o;
        _endpoint = new Uri(o.BaseUrl!.TrimEnd('/') + "/chat/completions");
        _http = new HttpClient(handler ?? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false })
        {
            Timeout = TimeSpan.FromSeconds(o.RequestTimeoutSeconds),
            MaxResponseContentBufferSize = MaxResponseBytes,
        };
        if (!string.IsNullOrEmpty(o.ApiKey)) _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", o.ApiKey);
    }

    private const int MaxRetries = 2;
    private const int MaxResponseBytes = 8 * 1024 * 1024;
    private static readonly TimeSpan MaxRetryAfter = TimeSpan.FromSeconds(30);

    /// <summary>Base of the exponential wait between retries when the server sends no Retry-After.</summary>
    public TimeSpan RetryBaseDelay { get; init; } = TimeSpan.FromSeconds(1);

    public void Dispose() => _http.Dispose();

    public string Name { get; }
    public string Model => _o.Model;
    public LlmLimits Limits => new(_o.ContextTokens, _o.MaxOutputTokens);

    public ILlmSession Start(string system, IReadOnlyList<LlmTool> tools) => new Session(this, system, tools);

    public async Task CheckAsync(CancellationToken ct)
    {
        var t = await Start("Reply with the single word ok.", []).SendAsync("ping", ct);
        if (t.Stop == LlmStop.Refusal) throw new LlmException("provider refused the health check");
    }

    private Task WaitAsync(int attempt, System.Net.Http.Headers.RetryConditionHeaderValue? retryAfter, CancellationToken ct)
    {
        var delay = RetryBaseDelay * Math.Pow(2, attempt);
        if (retryAfter?.Delta is { } d) delay = d;
        else if (retryAfter?.Date is { } at) delay = at - DateTimeOffset.UtcNow;
        if (delay < TimeSpan.Zero) delay = TimeSpan.Zero;
        if (delay > MaxRetryAfter) delay = MaxRetryAfter;
        return Task.Delay(delay, ct);
    }

    private sealed class Session : ILlmSession
    {
        private readonly OpenAiProvider _p;
        private readonly JsonArray _messages = [];
        private readonly JsonArray? _tools;

        public Session(OpenAiProvider p, string system, IReadOnlyList<LlmTool> tools)
        {
            _p = p;
            _messages.Add(new JsonObject { ["role"] = "system", ["content"] = system });
            if (tools.Count > 0)
            {
                _tools = [];
                foreach (var t in tools)
                    _tools.Add(new JsonObject
                    {
                        ["type"] = "function",
                        ["function"] = new JsonObject
                        {
                            ["name"] = t.Name,
                            ["description"] = t.Description,
                            ["parameters"] = JsonNode.Parse(t.InputSchemaJson),
                        },
                    });
            }
        }

        public Task<LlmTurn> SendAsync(string user, CancellationToken ct)
        {
            _messages.Add(new JsonObject { ["role"] = "user", ["content"] = user });
            return CallAsync(ct);
        }

        public Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, CancellationToken ct)
        {
            foreach (var r in results)
                _messages.Add(new JsonObject { ["role"] = "tool", ["tool_call_id"] = r.ToolCallId, ["content"] = r.IsError ? "Error: " + r.Content : r.Content });
            return CallAsync(ct);
        }

        private static async Task<string> ReadLimitedAsync(HttpContent content, CancellationToken ct)
        {
            if (content.Headers.ContentLength > MaxResponseBytes) throw new LlmException("the model server's answer was too large");
            await using var stream = await content.ReadAsStreamAsync(ct);
            using var ms = new MemoryStream();
            var buf = new byte[16 * 1024];
            int n;
            while ((n = await stream.ReadAsync(buf, ct)) > 0)
            {
                if (ms.Length + n > MaxResponseBytes) throw new LlmException("the model server's answer was too large");
                ms.Write(buf, 0, n);
            }
            return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
        }

        private async Task<LlmTurn> CallAsync(CancellationToken ct)
        {
            var body = new JsonObject
            {
                ["model"] = _p._o.Model,
                ["messages"] = JsonNode.Parse(_messages.ToJsonString()),
                ["max_tokens"] = _p._o.MaxOutputTokens,
                ["stream"] = false,
            };
            if (_tools is not null) { body["tools"] = JsonNode.Parse(_tools.ToJsonString()); body["tool_choice"] = "auto"; }

            string text;
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    using var req = new HttpRequestMessage(HttpMethod.Post, _p._endpoint)
                    {
                        Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json"),
                    };
                    using var resp = await _p._http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                    var code = (int)resp.StatusCode;
                    // Transient server answers are retried; timeouts and other errors are not.
                    if (code is 429 or 502 or 503 or 504 && attempt < MaxRetries)
                    {
                        await _p.WaitAsync(attempt, resp.Headers.RetryAfter, ct);
                        continue;
                    }
                    if (!resp.IsSuccessStatusCode) throw new LlmException($"the model server answered {code}");
                    text = await ReadLimitedAsync(resp.Content, ct);
                    break;
                }
                catch (HttpRequestException) when (attempt < MaxRetries)
                {
                    await _p.WaitAsync(attempt, null, ct);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (OperationCanceledException) { throw new LlmException("model request timed out"); }
                catch (HttpRequestException) { throw new LlmException("could not reach the model server"); }
            }

            JsonNode? root;
            try { root = JsonNode.Parse(text); }
            catch (JsonException) { throw new LlmException("the model server returned invalid JSON"); }
            try
            {
                var choice = root?["choices"]?.AsArray().FirstOrDefault();
                var msg = choice?["message"] as JsonObject ?? throw new LlmException("the model server returned no message");

                // reasoning_content is ignored on purpose: it is not part of the answer.
                var content = msg["content"] is JsonValue cv && cv.TryGetValue<string>(out var cs) ? cs : "";
                var refusal = msg["refusal"] is JsonValue rv && rv.TryGetValue<string>(out var rs) && !string.IsNullOrEmpty(rs);

                List<LlmToolCall> calls = [];
                var echo = new JsonArray();
                if (msg["tool_calls"] is JsonArray tcs)
                    foreach (var tc in tcs)
                    {
                        var fn = tc?["function"];
                        var name = fn?["name"]?.GetValue<string>() ?? "";
                        var id = tc?["id"] is JsonValue iv && iv.TryGetValue<string>(out var s) && !string.IsNullOrEmpty(s) ? s : "call_" + Guid.NewGuid().ToString("N");
                        var raw = fn?["arguments"] is JsonValue av && av.TryGetValue<string>(out var a) ? a : fn?["arguments"]?.ToJsonString() ?? "{}";
                        string? error = null;
                        JsonElement input = default;
                        try
                        {
                            using var doc = JsonDocument.Parse(string.IsNullOrWhiteSpace(raw) ? "{}" : raw);
                            if (doc.RootElement.ValueKind != JsonValueKind.Object) error = "arguments must be a JSON object";
                            else input = doc.RootElement.Clone();
                        }
                        catch (JsonException) { error = "arguments were not valid JSON; send a JSON object"; }
                        calls.Add(new LlmToolCall(id, name, error is null ? input : JsonDocument.Parse("{}").RootElement.Clone(), error));
                        // Invalid arguments are echoed as {} so the server accepts the history.
                        echo.Add(new JsonObject
                        {
                            ["id"] = id, ["type"] = "function",
                            ["function"] = new JsonObject { ["name"] = name, ["arguments"] = error is null ? raw : "{}" },
                        });
                    }

                var assistant = new JsonObject { ["role"] = "assistant", ["content"] = content.Length == 0 && calls.Count > 0 ? null : content };
                if (echo.Count > 0) assistant["tool_calls"] = echo;
                _messages.Add(assistant);

                var finish = choice?["finish_reason"]?.GetValue<string>();
                var stop = refusal || finish == "content_filter" ? LlmStop.Refusal
                    : calls.Count > 0 ? LlmStop.ToolUse
                    : finish == "length" ? LlmStop.MaxTokens
                    : finish is "stop" or null ? LlmStop.End
                    : LlmStop.Other;
                if (finish == "length" && calls.Count > 0) stop = LlmStop.MaxTokens;

                long inTok, outTok;
                var usage = root?["usage"];
                if (usage?["prompt_tokens"] is JsonValue pv && pv.TryGetValue<long>(out inTok) && usage?["completion_tokens"] is JsonValue ov && ov.TryGetValue<long>(out outTok)) { }
                else
                {
                    // Tolerate servers without usage: estimate at 3 characters per token.
                    inTok = (_messages.ToJsonString().Length + 2) / 3;
                    outTok = (content.Length + echo.ToJsonString().Length + 2) / 3;
                }
                return new LlmTurn(content, calls, stop, inTok, outTok);
            }
            catch (Exception e) when (e is InvalidOperationException or JsonException or FormatException or InvalidCastException)
            {
                throw new LlmException("the model server returned an unexpected answer");
            }
        }
    }
}
