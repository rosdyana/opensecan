using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

public sealed class RetentionCleanup(ScanStore scans, RepoStore repos, GitService git, IOptions<PrScanOptions> options, TimeProvider time,
    ILogger<RetentionCleanup> log)
{
    private static readonly TimeSpan KeepRefs = TimeSpan.FromDays(30), GcEvery = TimeSpan.FromDays(7);

    /// <summary>Removes old scans, then prunes git refs of finished PRs and runs gc at most weekly per repo. Git failures only log.</summary>
    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var removed = await scans.DeleteOlderThanAsync(now.AddDays(-options.Value.Scan.RetentionDays), ct);

        foreach (var repo in await repos.ListAsync(ct: ct))
        {
            try
            {
                var keep = await scans.ActivePrIdsSinceAsync(repo.Id, now - KeepRefs, ct);
                var last = await repos.LastGcAsync(repo.Id, ct);
                var gc = last is null || now - new DateTimeOffset(last.Value, TimeSpan.Zero) >= GcEvery;
                await git.PruneAsync(repo.Id, keep, gc, ct);
                if (gc && Directory.Exists(git.RepoPath(repo.Id))) await repos.SetLastGcAsync(repo.Id, now, ct);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogWarning("git cleanup of repo {Repo} failed: {Type}", repo.Id, e.GetType().Name);
            }
        }
        return removed;
    }
}

public sealed class RetentionService(RetentionCleanup cleanup, WorkerLock workerLock, TimeProvider time, ILogger<RetentionService> log, PrScan.Setup.SetupState? setup = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (setup?.Idle == true) return;
        using var timer = new PeriodicTimer(TimeSpan.FromHours(6), time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (!workerLock.Held) continue;
                try { var n = await cleanup.RunOnceAsync(stoppingToken); if (n > 0) log.LogInformation("retention removed {Count} old scans", n); }
                catch (Exception e) when (e is not OperationCanceledException) { log.LogWarning("retention failed: {Type}", e.GetType().Name); }
            }
        }
        catch (OperationCanceledException) { }
    }
}
