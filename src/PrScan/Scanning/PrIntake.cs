using PrScan.Ado;
using PrScan.Data;

namespace PrScan.Scanning;

/// <summary>Shared entry for the hook, the poller and re-scan. The PR is always re-read; payloads are only hints.</summary>
public sealed class PrIntake(RepoStore repos, ScanQueue queue, IAdoClient ado, GateRefresher refresher,
    AuditStore audit, ILogger<PrIntake> log)
{
    public async Task HandleHintAsync(string repoId, int prId, string trigger, CancellationToken ct)
    {
        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled) return;
        var pr = await ado.GetPullRequestAsync(repoId, prId, ct);
        if (pr is not null) await HandleAsync(repo, pr, trigger, ct);
    }

    public async Task HandleAsync(RepoRow repo, AdoPullRequest pr, string trigger, CancellationToken ct)
    {
        if (pr.Status != "active" || pr.SourceCommit.Length == 0) return;
        if (pr.IsDraft == true && !repo.ScanDrafts) return;
        var made = await queue.EnqueueAsync(repo.Id, pr.PullRequestId, pr.SourceCommit, pr.TargetRefName, pr.Title, trigger, ct: ct);
        if (made is null)
        {
            // Already known: people may have waived findings, so refresh the status without calling the AI.
            try { await refresher.RefreshAsync(repo, pr, ct); }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogWarning("gate refresh for PR {Pr} failed: {Type}", pr.PullRequestId, e.GetType().Name);
            }
        }
    }

    /// <summary>Re-scan of the current commit, requested by a person.</summary>
    public async Task<ScanRow?> RescanAsync(string repoId, int prId, string requestedBy, CancellationToken ct)
    {
        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled) return null;
        var pr = await ado.GetPullRequestAsync(repoId, prId, ct);
        if (pr is null || pr.Status != "active") return null;
        var s = await queue.EnqueueAsync(repo.Id, prId, pr.SourceCommit, pr.TargetRefName, pr.Title, "rescan", rescan: true, requestedBy: requestedBy, ct: ct);
        await audit.AddAsync(requestedBy, "rescan", $"{repoId}#{prId}", ct);
        return s;
    }
}

/// <summary>Re-reads our threads for the latest finished scan and reposts the status when the gate result changed.</summary>
public sealed class GateRefresher(ScanStore scans, FindingStore findings, IAdoClient ado, BotIdentity self, ThreadSync sync, ScanPublisher publisher)
{
    public async Task RefreshAsync(RepoRow repo, AdoPullRequest pr, CancellationToken ct)
    {
        var scan = await scans.LatestForPrAsync(repo.Id, pr.PullRequestId, [ScanStatus.Succeeded, ScanStatus.Failed], ct);
        if (scan is null || !scan.Matches(pr) || !scan.Published) return;
        var ourId = await self.GetAsync(ct);
        var threads = (await ado.ListThreadsAsync(repo.Id, pr.PullRequestId, ct)).Where(t => BotIdentity.IsOurs(t, ourId)).ToList();
        var rows = await sync.SyncAsync(repo.Id, pr.PullRequestId, await findings.ListForPrAsync(repo.Id, pr.PullRequestId, ct), threads, ct);
        var gate = Gate.Result(rows, repo.Gate, repo.QualityGate);
        var ps = await scans.GetPrStateAsync(repo.Id, pr.PullRequestId, ct);
        if (gate == scan.Status && ps.LastStatus == gate && ps.LastStatusCommit == scan.SourceCommit) return;
        await publisher.PublishAsync(scan, repo, pr, ct);
    }
}
