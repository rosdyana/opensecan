using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

/// <summary>Runs one scan from start to finish. Every failure path ends in status error; only the publisher posts succeeded.</summary>
public sealed class ScanProcessor(
    ScanStore scans, RepoStore repos, FindingStore findings, IAdoClient ado, GitService git, IProviderRegistry providers,
    Reviewer reviewer, ScanPublisher publisher, ThreadSync sync, BotIdentity self, IOptions<PrScanOptions> options,
    TimeProvider time, ILogger<ScanProcessor> log)
{
    /// <summary>How often a running scan checks whether a newer push superseded it.</summary>
    public TimeSpan WatchInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Replaceable in tests; by default asks the database whether the scan was superseded.</summary>
    public Func<long, CancellationToken, Task<bool>>? SupersededCheck { get; set; }
    private PrScanOptions O => options.Value;

    private sealed class Skip(string reason) : Exception(reason);

    private IDisposable? Scope(ScanRow scan) =>
        log.BeginScope(new Dictionary<string, object> { ["ScanId"] = scan.Id, ["RepoId"] = scan.RepoId, ["PrId"] = scan.PrId });

    public async Task RunAsync(ScanRow scan, CancellationToken stop)
    {
        using var logScope = Scope(scan);
        using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(O.Scan.TimeoutMinutes), time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stop, timeout.Token);
        var superseded = false;
        // A newer push (or another process) marks this scan superseded in the database; notice and stop spending tokens.
        var watch = Task.Run(async () =>
        {
            try
            {
                while (!linked.IsCancellationRequested)
                {
                    await Task.Delay(WatchInterval, linked.Token);
                    try
                    {
                        if (await (SupersededCheck?.Invoke(scan.Id, linked.Token) ?? scans.IsSupersededAsync(scan.Id, linked.Token))) { superseded = true; linked.Cancel(); }
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        // A busy database must not fault the scan; try again at the next tick.
                        log.LogWarning("supersede check for scan {Id} failed: {Type}", scan.Id, e.GetType().Name);
                    }
                }
            }
            catch (OperationCanceledException) { }
        }, CancellationToken.None);

        try
        {
            await RunCoreAsync(scan, linked.Token, stop);
        }
        catch (OperationCanceledException)
        {
            if (stop.IsCancellationRequested) return; // shutting down: the scan stays running and is retried on startup
            if (superseded) return;
            await FailAsync(scan, "the scan timed out");
        }
        catch (Skip s) { await scans.FinishAsync(scan.Id, ScanStatus.Superseded, "skipped: " + s.Message, ct: CancellationToken.None); }
        catch (OutdatedCommitException) { await scans.FinishAsync(scan.Id, ScanStatus.Outdated, "a newer commit exists", ct: CancellationToken.None); }
        catch (Exception e) when (e is ScanFailedException or LlmException or GitException or AdoException)
        {
            log.LogWarning("scan {Id} failed: {Message}", scan.Id, e.Message);
            await FailAsync(scan, e.Message);
        }
        catch (Exception e)
        {
            log.LogError(e, "scan {Id} failed unexpectedly", scan.Id);
            await FailAsync(scan, "internal error");
        }
        finally
        {
            linked.Cancel();
            await watch;
        }
    }

    private async Task RunCoreAsync(ScanRow scan, CancellationToken ct, CancellationToken shutdown)
    {
        var repo = await repos.GetAsync(scan.RepoId, ct);
        if (repo is null || !repo.Enabled) throw new Skip("repository is not enabled");
        var pr = await ado.GetPullRequestAsync(repo.Id, scan.PrId, ct) ?? throw new ScanFailedException("pull request not found");
        if (pr.Status != "active") throw new Skip("pull request is not active");
        if (pr.IsDraft == true && !repo.ScanDrafts) throw new Skip("draft pull request");
        if (!scan.Matches(pr)) throw new OutdatedCommitException();

        var provider = providers.Resolve(repo.Provider);
        await scans.SetProviderAsync(scan.Id, provider.Name, provider.Model, ct);

        var iterations = await ado.ListIterationsAsync(repo.Id, pr.PullRequestId, ct);
        int? iteration = iterations.Count == 0 ? null : iterations.Max(i => i.Id);
        if (iteration is { } itv) await scans.SetIterationAsync(scan.Id, itv, ct);
        scan = scan with { IterationId = iteration };
        await ado.SetStatusAsync(repo.Id, pr.PullRequestId, "pending", "AI scan in progress", publisher.ReportUrl(scan.Id), iteration, ct);

        var fork = pr.ForkSource?.Repository;
        var fetched = await git.FetchAsync(new GitFetchRequest(
            repo.Id, pr.Repository.Project?.Name ?? repo.Project,
            fork?.Id ?? repo.Id, fork?.Project?.Name ?? pr.Repository.Project?.Name ?? repo.Project,
            pr.PullRequestId, pr.SourceRefName, pr.TargetRefName, scan.SourceCommit), ct);

        // List the changed files first and apply the skip rules by path, so a huge lock file never becomes diff text.
        var changes = await git.ListChangesAsync(repo.Id, fetched.MergeBase, fetched.SourceSha, 16L * 1024 * 1024, ct);
        var globRx = O.Scan.EffectiveSkipGlobs.Select(SkipRules.ToRegex).ToList();
        var keptPaths = new List<string>();
        List<Skipped> preSkipped = [];
        foreach (var f in changes)
        {
            var reason = SkipRules.Reason(f.Path, f.Binary, f.Status == 'D', f.Added, f.Removed, globRx, O.Scan.EffectiveSkipGlobs);
            if (reason is null) keptPaths.Add(f.Path); else preSkipped.Add(new Skipped(f.Path, reason));
        }
        var diff = await git.DiffPathsAsync(repo.Id, fetched.MergeBase, fetched.SourceSha, keptPaths, (long)O.Scan.MaxDiffTokens * 3 * 3, ct);
        if (diff.Truncated) throw new ScanFailedException("PR too large");
        var files = DiffParser.Parse(diff.Text);
        var view = new DiffView(files,
            changes.Where(c => c.Status != 'D').Select(c => c.Path).ToHashSet(StringComparer.Ordinal),
            preSkipped.Select(s => s.Path).ToHashSet(StringComparer.Ordinal));

        // People may have waived findings since the last scan: read that first so the prompt and the gate are current.
        var ourId = await self.GetAsync(ct);
        var threads = (await ado.ListThreadsAsync(repo.Id, pr.PullRequestId, ct)).Where(t => BotIdentity.IsOurs(t, ourId)).ToList();
        var earlier = await sync.SyncAsync(repo.Id, pr.PullRequestId, await findings.ListForPrAsync(repo.Id, pr.PullRequestId, ct), threads, false, ct);
        var earlierForPrompt = earlier.Where(e => e.State == FindingState.Open)
            .Select(e => new EarlierFinding(e.Id, e.File, e.Line, e.Severity, e.Title, e.Waived)).ToList();

        var review = await reviewer.ReviewAsync(new ReviewInput(pr.Title, pr.Description, files, earlierForPrompt, provider,
            git.OpenReader(repo.Id, fetched.SourceSha), preSkipped), ct);

        // A push during the scan makes this result stale: post nothing.
        var again = await ado.GetPullRequestAsync(repo.Id, pr.PullRequestId, ct);
        if (again is null || !scan.Matches(again) || again.Status != "active") throw new OutdatedCommitException();

        var anchored = Anchoring.Anchor(review.Findings, files);
        // Compared against the commit where the finding was last reported or claimed present, not the last scan.
        Task<bool?> Changed(FindingRow e) => e.LastSeenCommit.Length == 0
            ? Task.FromResult<bool?>(null)
            : git.FileChangedBetweenAsync(repo.Id, e.LastSeenCommit, scan.SourceCommit, e.File, ct);
        var rows = await Reconciler.ReconcileAsync(scan.Id, repo.Id, pr.PullRequestId, scan.SourceCommit, earlier, anchored, review.Claims, view, Changed);

        var gate = Gate.Result(rows, repo.Gate);
        var saved = await scans.SaveResultAsync(scan.Id, gate, review.Summary, gate, review.InputTokens, review.OutputTokens, review.ToolCalls,
            rows, review.Skipped.Select(s => new SkippedFile(s.Path, s.Reason)).ToList(), ct);
        if (!saved) return; // superseded while reviewing

        var fresh = (await scans.GetAsync(scan.Id, ct))!;
        try
        {
            // Publishing is tied to shutdown only: a timeout or a supersede check must not leave threads half posted.
            await publisher.PublishAsync(fresh, repo, again, true, shutdown);
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            log.LogError(e, "publishing scan {Id} failed", scan.Id);
            await scans.MarkPublishFailedAsync(scan.Id, "could not publish the results to Azure DevOps", CancellationToken.None);
            await TryPostErrorAsync(fresh, "could not publish the results");
        }
    }

    /// <summary>Re-posts results that were saved but never fully published (restart recovery). No AI is called.</summary>
    public async Task PublishExistingAsync(ScanRow scan, CancellationToken ct)
    {
        using var logScope = Scope(scan);
        try
        {
            var repo = await repos.GetAsync(scan.RepoId, ct);
            if (repo is null || !repo.Enabled) return;
            var pr = await ado.GetPullRequestAsync(repo.Id, scan.PrId, ct);
            if (pr is null || pr.Status != "active" || !scan.Matches(pr)) return;
            await publisher.PublishAsync(scan, repo, pr, false, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            log.LogError(e, "re-publishing scan {Id} failed", scan.Id);
            await scans.MarkPublishFailedAsync(scan.Id, "could not publish the results to Azure DevOps", CancellationToken.None);
            await TryPostErrorAsync(scan, "could not publish the results");
        }
    }

    /// <summary>For scans that were running when the service stopped twice: post error while the PR still has that commit.</summary>
    public Task PostInterruptedAsync(ScanRow scan) => TryPostErrorAsync(scan, "the scan was interrupted by a restart");

    private async Task FailAsync(ScanRow scan, string message)
    {
        var changed = await scans.FinishAsync(scan.Id, ScanStatus.Error, message);
        if (changed) await TryPostErrorAsync(scan, message);
    }

    private async Task TryPostErrorAsync(ScanRow scan, string message)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60), time);
            var repo = await repos.GetAsync(scan.RepoId, cts.Token);
            if (repo is null) return;
            var pr = await ado.GetPullRequestAsync(repo.Id, scan.PrId, cts.Token);
            // Only while the PR still points at the scanned commit; a status for an old commit would mislead.
            if (pr is null || !scan.Matches(pr)) return;
            var desc = ("AI scan error: " + message);
            await ado.SetStatusAsync(repo.Id, scan.PrId, "error", desc.Length > 250 ? desc[..250] : desc, publisher.ReportUrl(scan.Id), (int?)scan.IterationId, cts.Token);
        }
        catch (Exception e)
        {
            log.LogWarning("could not post the error status for scan {Id}: {Type}", scan.Id, e.GetType().Name);
        }
    }
}
