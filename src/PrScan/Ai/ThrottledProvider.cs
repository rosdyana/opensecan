
namespace PrScan.Ai;

/// <summary>
/// Caps the requests in flight for one provider. The registry keeps one instance per provider, so the cap is shared by
/// every scan. The slot is held only while a request runs, never while a scan works on tool results.
/// </summary>
public sealed class ThrottledProvider(ILlmProvider inner, int maxParallel) : ILlmProvider, IDisposable
{
    private readonly SemaphoreSlim _slots = new(maxParallel, maxParallel);

    public int MaxParallel => maxParallel;
    public string Name => inner.Name;
    public string Model => inner.Model;
    public LlmLimits Limits => inner.Limits;
    public ILlmSession Start(string system, IReadOnlyList<LlmTool> tools) => new Session(this, inner.Start(system, tools));
    public Task CheckAsync(CancellationToken ct) => inner.CheckAsync(ct);

    public void Dispose()
    {
        (inner as IDisposable)?.Dispose();
        _slots.Dispose();
    }

    private async Task<T> RunAsync<T>(Func<Task<T>> send, CancellationToken ct)
    {
        await _slots.WaitAsync(ct);
        try { return await send(); }
        finally { _slots.Release(); }
    }

    private sealed class Session(ThrottledProvider p, ILlmSession s) : ILlmSession
    {
        public Task<LlmTurn> SendAsync(string user, CancellationToken ct) => p.RunAsync(() => s.SendAsync(user, ct), ct);
        public Task<LlmTurn> SendAsync(IReadOnlyList<LlmToolResult> results, CancellationToken ct) => p.RunAsync(() => s.SendAsync(results, ct), ct);
    }
}
