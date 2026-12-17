using System.Text.Json;
using Anthropic;
using Anthropic.Foundry;
using Anthropic.Models.Messages;
using PrScan.Options;

namespace PrScan.Ai;

public sealed class FoundryProvider : ILlmProvider
{
    private const int MaxRetries = 2;

    private readonly AnthropicClient _client;
    private readonly ProviderOptions _o;

    public FoundryProvider(string name, ProviderOptions o)
    {
        Name = name;
        _o = o;
        // Explicit key credentials only: never let the SDK walk the default Azure credential chain.
        // The SDK builds the base URL from the resource name; BaseUrl overrides it.
        var creds = new AnthropicFoundryApiKeyCredentials(o.ApiKey ?? "", o.Resource ?? "resource");
        var timeout = TimeSpan.FromSeconds(o.RequestTimeoutSeconds);
        // Two SDK retries for transient errors (429, 5xx); each attempt has its own timeout and the scan timeout bounds the total.
        _client = string.IsNullOrWhiteSpace(o.BaseUrl)
            ? new AnthropicFoundryClient(creds) { MaxRetries = MaxRetries, Timeout = timeout }
            : new AnthropicFoundryClient(creds) { BaseUrl = o.BaseUrl, MaxRetries = MaxRetries, Timeout = timeout };
    }

    public string Name { get; }
    public string Model => _o.Model;
    public LlmLimits Limits => new(_o.ContextTokens, _o.MaxOutputTokens);

    public ILlmSession Start(string system, IReadOnlyList<LlmTool> tools) => new Session(this, system, tools);

    public async Task CheckAsync(CancellationToken ct)
    {
        var s = Start("Reply with the single word ok.", []);
        var t = await s.SendAsync("ping", ct);
        if (t.Stop is LlmStop.Refusal) throw new LlmException("provider refused the health check");
    }

    private sealed class Session(FoundryProvider p, string system, IReadOnlyList<LlmTool> tools) : ILlmSession
    {
        private readonly List<MessageParam> _messages = [];

        public Task<LlmTurn> SendAsync(string user, CancellationToken ct)
        {
            _messages.Add(new UserMessageParam { Content = user });
            return CallAsync(ct);
        }

        public Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, CancellationToken ct)
        {
            // All results of one turn go into a single user message.
            List<ContentBlockParam> blocks = [];
            foreach (var r in results)
                blocks.Add(new ToolResultBlockParam { ToolUseID = r.ToolCallId, Content = r.Content, IsError = r.IsError });
            _messages.Add(new UserMessageParam { Content = blocks });
            return CallAsync(ct);
        }

        private async Task<LlmTurn> CallAsync(CancellationToken ct)
        {
            Message response;
            try
            {
                response = await p._client.Messages.Create(BuildRequest(), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (OperationCanceledException) { throw new LlmException("model request timed out"); }
            catch (Exception ex) when (ex is not LlmException)
            {
                for (Exception? e = ex; e is not null; e = e.InnerException)
                    if (e is TimeoutException or OperationCanceledException) throw new LlmException("model request timed out");
                // Never forward ex.Message: SDK errors can echo request details.
                throw new LlmException($"model request failed ({ex.GetType().Name})");
            }

            // Echo every block unchanged; never call Validate() on these wrapped params.
            _messages.Add(new AssistantMessageParam { Content = response.Content.Select(b => new ContentBlockParam(b.Json)).ToList() });

            var text = new System.Text.StringBuilder();
            List<LlmToolCall> calls = [];
            foreach (var block in response.Content)
            {
                if (block.TryPickText(out TextBlock? tb)) text.Append(tb.Text);
                else if (block.TryPickToolUse(out ToolUseBlock? tu))
                {
                    var input = JsonSerializer.SerializeToElement(tu.Input);
                    calls.Add(new LlmToolCall(tu.ID, tu.Name, input));
                }
            }

            var raw = response.StopReason?.Raw();
            var stop = raw switch
            {
                "end_turn" or "stop_sequence" => LlmStop.End,
                "tool_use" => LlmStop.ToolUse,
                "max_tokens" => LlmStop.MaxTokens,
                "refusal" => LlmStop.Refusal,
                _ => LlmStop.Other,
            };
            var u = response.Usage;
            long input_ = u.InputTokens + (u.CacheReadInputTokens ?? 0) + (u.CacheCreationInputTokens ?? 0);
            return new LlmTurn(text.ToString(), calls, stop, input_, u.OutputTokens);
        }

        private MessageCreateParams BuildRequest()
        {
            List<ToolUnion> toolDefs = [];
            foreach (var t in tools)
            {
                // The raw schema goes through unchanged so additionalProperties:false survives (strict tools need it).
                var schema = JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(t.InputSchemaJson)!;
                toolDefs.Add(new Tool
                {
                    Name = t.Name,
                    Description = t.Description,
                    Strict = t.Strict,
                    InputSchema = InputSchema.FromRawUnchecked(schema),
                });
            }

            return new MessageCreateParams
            {
                Model = p._o.Model,
                MaxTokens = p._o.MaxOutputTokens,
                System = new List<TextBlockParam> { new() { Text = system } },
                Messages = _messages.ToList(),
                Tools = toolDefs,
                ToolChoice = new ToolChoiceAuto(),
                CacheControl = new CacheControlEphemeral(),
                OutputConfig = new OutputConfig { Effort = ParseEffort(p._o.Effort) },
            };
        }

        private static Effort ParseEffort(string? e) => e?.ToLowerInvariant() switch
        {
            "low" => Effort.Low,
            "medium" => Effort.Medium,
            "high" or null or "" => Effort.High,
            "xhigh" => Effort.Xhigh,
            "max" => Effort.Max,
            _ => throw new LlmException("unknown effort setting"),
        };
    }
}
