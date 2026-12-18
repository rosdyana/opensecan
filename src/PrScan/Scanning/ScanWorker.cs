using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Scanning;

/// <summary>When the worker loop last ran to the end without an error; shown on the health page.</summary>
public sealed class WorkerStatus(TimeProvider time)
{
    private long _ticks;
    public DateTimeOffset? LastLoopAt => _ticks == 0 ? null : new DateTimeOffset(Interlocked.Read(ref _ticks), TimeSpan.Zero);
    public void Touch() => Interlocked.Exchange(ref _ticks, time.GetUtcNow().UtcTicks);
}

public sealed class ScanWorker(WorkerLock workerLock, ScanStore scans, ScanQueue queue, ScanProcessor processor, WorkerStatus status,
    IOptions<PrScanOptions> options, ILogger<ScanWorker> log, PrScan.Setup.SetupState? setup = null) : BackgroundService
{
    public TimeSpan LockRetry { get; init; } = TimeSpan.FromSeconds(5);
    public TimeSpan IdleWait { get; init; } = TimeSpan.FromSeconds(1);
    public TimeSpan ErrorBackoff { get; init; } = TimeSpan.FromSeconds(5);

    // Only cancellation ends the worker: a busy database or a failed recovery must not stop scanning for good.
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (setup?.Idle == true) return; // setup mode or Azure DevOps not entered yet: nothing to scan
        List<Task> running = [];
        try
        {
            await workerLock.AcquireAsync(LockRetry, stoppingToken);

            for (var recovered = false; !recovered;)
            {
                try { await RecoverAsync(stoppingToken); recovered = true; }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.LogError(e, "recovery at startup failed; trying again");
                    await Task.Delay(ErrorBackoff, stoppingToken);
                }
            }

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    running.RemoveAll(t => t.IsCompleted);
                    while (running.Count < options.Value.Scan.MaxParallel)
                    {
                        var scan = await scans.ClaimNextAsync(stoppingToken);
                        if (scan is null) break;
                        running.Add(Task.Run(() => processor.RunAsync(scan, stoppingToken), CancellationToken.None));
                    }
                    status.Touch();
                    await queue.WaitAsync(IdleWait, stoppingToken);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.LogError(e, "worker loop failed; backing off");
                    await Task.Delay(ErrorBackoff, stoppingToken);
                }
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            try { await Task.WhenAll(running); } catch (Exception e) { log.LogWarning("a scan ended with {Type} during shutdown", e.GetType().Name); }
        }
    }

    /// <summary>Interrupted scans are retried once; a second interruption ends in error. Unpublished results are posted again.</summary>
    public async Task RecoverAsync(CancellationToken ct)
    {
        foreach (var dead in await scans.RecoverRunningAsync(ct)) await processor.PostInterruptedAsync(dead);
        foreach (var s in await scans.ListUnpublishedAsync(ct)) await processor.PublishExistingAsync(s, ct);
    }
}
