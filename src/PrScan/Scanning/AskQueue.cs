namespace PrScan.Scanning;

/// <summary>PRs that may have a new "/ask" comment. In memory only: the poller finds them again after a restart.</summary>
public sealed class AskQueue : IDisposable
{
    private readonly Lock _lock = new();
    private readonly List<(string RepoId, int PrId)> _items = [];
    private readonly SemaphoreSlim _signal = new(0);

    public int Count { get { lock (_lock) return _items.Count; } }

    public IReadOnlyList<(string RepoId, int PrId)> Snapshot() { lock (_lock) return [.. _items]; }

    /// <summary>False when the PR is already waiting (a duplicate hook and the poller make one piece of work).</summary>
    public bool Enqueue(string repoId, int prId)
    {
        lock (_lock)
        {
            if (_items.Contains((repoId, prId))) return false;
            _items.Add((repoId, prId));
        }
        _signal.Release();
        return true;
    }

    public bool TryTake(out (string RepoId, int PrId) item)
    {
        lock (_lock)
        {
            if (_items.Count == 0) { item = default; return false; }
            item = _items[0];
            _items.RemoveAt(0);
            return true;
        }
    }

    public async Task WaitAsync(TimeSpan delay, CancellationToken ct)
    {
        try { await _signal.WaitAsync(delay, ct); }
        catch (OperationCanceledException) { /* shutting down */ }
    }

    public void Dispose() => _signal.Dispose();
}
