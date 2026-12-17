using PrScan.Scanners;

namespace PrScan.Ai;

/// <summary>
/// Every string that goes to a model passes through here: the system prompt, every user message (title, description, diff, earlier
/// findings, old code) and every tool result. The registry hands out only providers wrapped like this, so no caller can bypass it.
/// </summary>
public sealed class RedactingProvider(ILlmProvider inner) : ILlmProvider, IDisposable
{
    public string Name => inner.Name;
    public string Model => inner.Model;
    public LlmLimits Limits => inner.Limits;
    public ILlmSession Start(string system, IReadOnlyList<LlmTool> tools) => new Session(inner.Start(SecretRedactor.Redact(system), tools));
    public Task CheckAsync(CancellationToken ct) => inner.CheckAsync(ct);
    public void Dispose() => (inner as IDisposable)?.Dispose();

    private sealed class Session(ILlmSession s) : ILlmSession
    {
        public Task<LlmTurn> SendAsync(string user, CancellationToken ct) => s.SendAsync(SecretRedactor.Redact(user), ct);

        public Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, CancellationToken ct) =>
            s.SendAsync([.. results.Select(r => r with { Content = SecretRedactor.Redact(r.Content) })], ct);
    }
}
