namespace PrScan.Scanning;

/// <summary>Answers "/ask" comments in the background, so the hook only has to queue and answer at once.</summary>
public sealed class AskWorker(AskQueue queue, AskService ask, WorkerLock workerLock, ILogger<AskWorker> log, PrScan.Setup.SetupState? setup = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (setup?.Idle == true) return;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Only the process that holds the worker lock acts, like the scan worker and the poller.
                if (!workerLock.Held) { await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken); continue; }
                if (!queue.TryTake(out var item)) { await queue.WaitAsync(TimeSpan.FromSeconds(1), stoppingToken); continue; }
                try { await ask.ProcessPrAsync(item.RepoId, item.PrId, stoppingToken); }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.LogWarning("answering /ask comments of PR {Pr} failed: {Type}", item.PrId, e.GetType().Name);
                }
            }
        }
        catch (OperationCanceledException) { }
    }
}
