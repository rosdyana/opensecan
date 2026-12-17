namespace PrScan.Dependencies;

/// <summary>Starts a database update in the background for the health page button. One at a time: a second click while one runs does nothing.</summary>
public sealed class OsvUpdateTrigger(OsvDatabase db, IHostApplicationLifetime lifetime, ILogger<OsvUpdateTrigger> log)
{
    private int _running;

    /// <summary>The update that was started last, so tests can wait for it.</summary>
    public Task? Current { get; private set; }

    public bool TryStart()
    {
        if (Interlocked.CompareExchange(ref _running, 1, 0) != 0) return false;
        // Tied to the application stopping, not to the request that clicked the button.
        Current = Task.Run(async () =>
        {
            try { await db.UpdateAsync(null, lifetime.ApplicationStopping); }
            catch (OperationCanceledException) { /* shutting down */ }
            catch (Exception e) { log.LogError(e, "manual OSV update failed"); }
            finally { Interlocked.Exchange(ref _running, 0); }
        }, CancellationToken.None);
        return true;
    }
}
