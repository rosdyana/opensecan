using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>The durable queue is the scans table. This adds the wake-up signal for the worker.</summary>
public sealed class ScanQueue(ScanStore scans) : IDisposable
{
    private readonly SemaphoreSlim _signal = new(0);

    /// <summary>Null when the scan already exists (no-op). A different commit supersedes the older scans of that PR.</summary>
    public async Task<ScanRow?> EnqueueAsync(string repoId, int prId, string commit, string targetRef, string title, string trigger,
        bool rescan = false, string? requestedBy = null, CancellationToken ct = default)
    {
        var r = await scans.EnqueueAsync(repoId, prId, commit, targetRef, title, trigger, rescan, requestedBy, ct);
        if (r.Scan is not null) _signal.Release();
        return r.Scan;
    }

    public void Dispose() => _signal.Dispose();

    /// <summary>Waits until something is queued or the delay passes; other processes are noticed by the delay.</summary>
    public async Task WaitAsync(TimeSpan delay, CancellationToken ct)
    {
        try { await _signal.WaitAsync(delay, ct); }
        catch (OperationCanceledException) { /* shutting down */ }
    }
}
