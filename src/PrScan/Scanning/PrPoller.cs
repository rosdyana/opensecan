using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Scanning;

public sealed class PrPoller(RepoStore repos, IAdoClient ado, PrIntake intake, AskQueue ask, ILogger<PrPoller> log)
{
    public async Task PollOnceAsync(CancellationToken ct)
    {
        foreach (var repo in await repos.ListAsync(enabledOnly: true, ct: ct))
        {
            try
            {
                foreach (var pr in await ado.ListActivePullRequestsAsync(repo.Id, ct))
                {
                    await intake.HandleAsync(repo, pr, "poll", ct);
                    ask.Enqueue(repo.Id, pr.PullRequestId); // fallback for a missed "commented on" hook; the worker looks for /ask comments
                }
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogWarning("polling repo {Repo} failed: {Type}", repo.Id, e.GetType().Name);
            }
        }
    }
}

public sealed class PollerService(PrPoller poller, WorkerLock workerLock, IOptions<PrScanOptions> options, TimeProvider time, ILogger<PollerService> log, PrScan.Setup.SetupState? setup = null) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var secs = options.Value.Ado.PollSeconds;
        if (secs <= 0 || setup?.Idle == true) return;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(secs), time);
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (!workerLock.Held) continue;
                try { await poller.PollOnceAsync(stoppingToken); }
                catch (Exception e) when (e is not OperationCanceledException) { log.LogError(e, "polling failed; trying again at the next tick"); }
            }
        }
        catch (OperationCanceledException) { }
    }
}
