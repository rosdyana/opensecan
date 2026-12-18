using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanners;

namespace PrScan.Scanning;

/// <summary>Runs one scan from start to finish. Every failure path ends in status error; only the publisher posts succeeded.</summary>
public sealed class ScanProcessor(
    ScanStore scans, RepoStore repos, FindingStore findings, IAdoClient ado, GitService git, IProviderRegistry providers,
    Reviewer reviewer, EarlierChecker checker, FindingVerifier verifier, IncrementalPlanner planner, ScannerRunner scannerRunner, ScanPublisher publisher, ThreadSync sync, BotIdentity self, FalsePositiveStore falsePositives, IOptions<PrScanOptions> options,
    TimeProvider time, ILogger<ScanProcessor> log, PrScan.Notifications.Notifier notifier)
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

        // Built-in only: no provider is resolved, so a repo without a working provider still gets its built-in checks.
        var aiOn = !repo.BuiltInOnly;
        var what = scannerRunner.WhatRan(repo);
        await scans.SetChecksAsync(scan.Id, what, ct);
        await scans.SetTrialAsync(scan.Id, repo.Trial, ct);
        scan = scan with { Checks = what, Trial = repo.Trial };
        ILlmProvider? provider = null;
        if (aiOn)
        {
            provider = providers.Resolve(repo.Provider);
            await scans.SetProviderAsync(scan.Id, provider.Name, provider.Model, ct);
        }

        var iterations = await ado.ListIterationsAsync(repo.Id, pr.PullRequestId, ct);
        int? iteration = iterations.Count == 0 ? null : iterations.Max(i => i.Id);
        if (iteration is { } itv) await scans.SetIterationAsync(scan.Id, itv, ct);
        scan = scan with { IterationId = iteration };
        await ado.SetStatusAsync(repo.Id, pr.PullRequestId, "pending", $"PR scan in progress ({what})", publisher.ReportUrl(scan.Id), iteration, ct);

        var fork = pr.ForkSource?.Repository;
        var fetched = await git.FetchAsync(new GitFetchRequest(
            repo.Id, pr.Repository.Project?.Name ?? repo.Project,
            fork?.Id ?? repo.Id, fork?.Project?.Name ?? pr.Repository.Project?.Name ?? repo.Project,
            pr.PullRequestId, pr.SourceRefName, pr.TargetRefName, scan.SourceCommit), ct);

        // List the changed files first and apply the skip rules by path, so a huge lock file never becomes diff text.
        var changes = await git.ListChangesAsync(repo.Id, fetched.MergeBase, fetched.SourceSha, 16L * 1024 * 1024, ct);

        // The built-in scanners run first, over the whole PR diff (also when the AI review is incremental, and over files the AI skips).
        // A scanner that fails or times out fails the scan: it is never ignored.
        // The rules file comes from the target commit only: a pull request cannot change the rules it is judged by.
        var rulesLoad = await RulesFile.LoadAsync(git, repo.Id, fetched.TargetSha, ct);
        var rules = rulesLoad?.Rules;
        List<string> rulesLines = [rules is not null ? RulesStatus.Applied(fetched.TargetSha) : rulesLoad is not null ? RulesStatus.Invalid(rulesLoad.Error!) : RulesStatus.None];
        if (rulesLoad?.Error is { } rulesError) rulesLines.Add(RulesStatus.InvalidWarning(rulesError));
        if (changes.Any(c => c.Path == RulesFile.Path)) rulesLines.Add(RulesStatus.ChangedInPr);

        var builtIn = await scannerRunner.RunAsync(repo, repo.Id, fetched, changes, ct, rules);
        await scans.SetWarningsAsync(scan.Id, [.. builtIn.Warnings, .. rulesLines], ct);

        string[] skipGlobs = [.. O.Scan.EffectiveSkipGlobs, .. rules?.IgnorePaths ?? []];
        var globRx = skipGlobs.Select(SkipRules.ToRegex).ToList();
        List<ChangedFile> candidates = [];
        List<Skipped> preSkipped = [];
        foreach (var f in changes)
        {
            var reason = SkipRules.Reason(f.Path, f.Binary, f.Status == 'D', f.Added, f.Removed, globRx, skipGlobs);
            if (reason is null) candidates.Add(f); else preSkipped.Add(new Skipped(f.Path, reason));
        }

        var configHash = ScanFingerprint.ConfigHash(O.Scan, rules?.Fingerprint());
        ReviewPlan plan;
        List<DiffFile> files;
        if (aiOn)
        {
            plan = await planner.PlanAsync(scan, provider!, configHash, candidates, ct);
            // "PR too large" applies to the AI review only: the scanners read file by file and have their own limits.
            var diff = plan.ToReview.Count == 0
                ? new GitDiff("", false)
                : await git.DiffPathsAsync(repo.Id, fetched.MergeBase, fetched.SourceSha, plan.ToReview.Select(c => c.Path).ToList(), (long)O.Scan.MaxDiffTokens * 3 * 3, ct);
            if (diff.Truncated) throw new ScanFailedException("PR too large");
            files = DiffParser.Parse(diff.Text);
        }
        else
        {
            plan = new ReviewPlan(ReviewPlan.BuiltInOnly, "the AI review is switched off for this repository", [], []);
            files = [];
        }
        var view = new DiffView(
            changes.Where(c => c.Status != 'D').Select(c => c.Path).ToHashSet(StringComparer.Ordinal),
            preSkipped.Select(s => s.Path).ToHashSet(StringComparer.Ordinal));

        // People may have waived findings since the last scan: read that first so the prompt and the gate are current.
        var ourId = await self.GetAsync(ct);
        var threads = (await ado.ListThreadsAsync(repo.Id, pr.PullRequestId, ct)).Where(t => BotIdentity.IsOurs(t, ourId)).ToList();
        var earlier = await sync.SyncAsync(repo.Id, pr.PullRequestId, await findings.ListForPrAsync(repo.Id, pr.PullRequestId, ct), threads, ct);
        // Built-in rows never go to the AI: not in the prompt with an id, not to the check of earlier findings, not to the reconciler.
        var earlierAi = earlier.Where(e => !e.IsBuiltIn).ToList();
        var earlierForPrompt = earlierAi.Where(e => e.State == FindingState.Open)
            .Select(e => new EarlierFinding(e.Id, e.File, e.Line, e.Severity, e.Title, e.Waived)).ToList();
        var builtInNotes = builtIn.Findings.Where(b => !b.Finding.Existing)
            .Select(b => new BuiltInNote(b.Finding.File, b.Finding.Line, b.Finding.Severity, b.Finding.Title)).ToList();

        var budget = new ScanBudget(O.Scan);
        ReviewResult review = new([], [], [], []);
        Dictionary<long, CheckVerdict> verdicts = [];
        HashSet<long> changedSince = [];
        HashSet<string> skippedNow = new(StringComparer.Ordinal);
        List<FindingRow> rows = [];
        var verifyNote = "";
        if (aiOn)
        {
            var allPaths = changes.Select(c => c.Path).ToHashSet(StringComparer.Ordinal);
            var (toCheck, changed, changedFiles) = await SelectChecksAsync(repo.Id, scan, earlierAi, view, allPaths, ct);
            changedSince = changed;

            // The review and the check of earlier findings do not depend on each other, so they run side by side.
            using var both = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var checkTask = checker.CheckAsync(new CheckRequest(repo.Id, fetched.SourceSha, toCheck, changedFiles, provider!, budget), both.Token);
            try
            {
                review = await reviewer.ReviewAsync(new ReviewInput(pr.Title, pr.Description, files, earlierForPrompt, provider!,
                    git.OpenReader(repo.Id, fetched.SourceSha), budget, preSkipped, builtInNotes, rules?.AiInstructions), both.Token);
            }
            catch
            {
                await both.CancelAsync();
                try { await checkTask; } catch (Exception) { /* the review's failure is the one that counts */ }
                throw;
            }
            verdicts = await checkTask;
            // Not reviewed after all: skipped by the reviewer, or never parsed under its own name (git quotes unusual names in a diff).
            var parsed = files.Select(f => f.Path).ToHashSet(StringComparer.Ordinal);
            skippedNow = review.Skipped.Select(s => s.Path).Concat(plan.ToReview.Where(c => !parsed.Contains(c.Path)).Select(c => c.Path)).ToHashSet(StringComparer.Ordinal);

            // The stored line text of an AI finding is the diff line: secrets in it are replaced before anything is stored.
            var anchored = Anchoring.Anchor(review.Findings, files).Select(a => a with { LineText = SecretRedactor.RedactLine(a.LineText, int.MaxValue) }).ToList();
            // Reconciling and the second check of new critical and high findings, before the PR is re-read, so a push during it ends as outdated.
            var reconciled = await verifier.ReconcileAsync(new AiReconcileInput(scan.Id, repo.Id, pr.PullRequestId, scan.SourceCommit, earlierAi, anchored, verdicts, changedSince,
                new DiffView(view.ChangedPaths, view.SkippedPaths.Union(skippedNow).ToHashSet(StringComparer.Ordinal)), files,
                plan.Carried.Select(c => c.Path).ToHashSet(StringComparer.Ordinal), provider!, budget), ct);
            rows = reconciled.Rows;
            verifyNote = reconciled.Note;
        }

        // A push during the scan makes this result stale: post nothing.
        var again = await ado.GetPullRequestAsync(repo.Id, pr.PullRequestId, ct);
        if (again is null || !scan.Matches(again) || again.Status != "active") throw new OutdatedCommitException();

        if (!aiOn)
        {
            // Built-in only: the AI findings stay as they are (and stay linked to this scan, so retention keeps them).
            rows = [.. earlierAi.Where(e => e.State is FindingState.Open or FindingState.Rejected).Select(e => e with { LastScanId = scan.Id })];
        }
        rows.AddRange(BuiltInReconciler.Reconcile(scan.Id, repo.Id, pr.PullRequestId, scan.SourceCommit, earlier, builtIn, view.ChangedPaths));

        // F39: a new finding that matches a false positive stored for this repository is waived before anything is published, so it gets no thread.
        rows = FalsePositiveKey.Apply(rows, await falsePositives.KeysAsync(repo.Id, ct));

        var gate = Gate.Result(rows, repo.Gate, repo.QualityGate);
        // Files the reviewer skipped after parsing count as skipped too: the next scan must not carry them over and lose them from the list.
        var outcomes = changes.Select(c => new ScanFile(c.Path, c.BaseBlob, c.SourceBlob,
            !aiOn || skippedNow.Contains(c.Path) ? FileOutcome.Skipped : plan.Carried.Contains(c) ? FileOutcome.Carried : FileOutcome.Reviewed)).ToList();
        string note, summary;
        List<SummaryItem>? summaryItems = null;
        if (aiOn)
        {
            note = plan.Kind == ReviewPlan.Full ? $"Everything was reviewed ({plan.Reason})." : $"{plan.Reason}; the other {plan.Carried.Count} keep their earlier results.";
            if (verifyNote.Length > 0) note += " " + verifyNote;
            summaryItems = await BuildSummaryItemsAsync(scan, plan, review, outcomes, ct);
            var reviewedAny = files.Any(f => !skippedNow.Contains(f.Path));
            summary = PrSummary.Render(summaryItems) is { Length: > 0 } text ? text
                : reviewedAny ? "The review gave no summary of this change."
                : plan.Kind == ReviewPlan.Incremental ? "No file changed since the last review." : "No reviewable changes: every changed file was skipped.";
        }
        else
        {
            var fresh = rows.Count(r => r.IsBuiltIn && r.State == FindingState.Open && !r.Existing);
            var old = rows.Count(r => r.IsBuiltIn && r.State == FindingState.Open && r.Existing);
            note = "Only the built-in checks ran for this repository.";
            summary = $"Built-in checks only. Open findings from this pull request: {fresh}. Existing problems in touched files (report only): {old}.";
        }
        List<SkippedFile> skippedList = [.. review.Skipped.Select(s => new SkippedFile(s.Path, s.Reason)), .. builtIn.Skipped.Select(s => new SkippedFile(s.Path, s.Reason))];
        var saved = await scans.SaveResultAsync(scan.Id, gate, summary, gate, budget.InputTokens, budget.OutputTokens, budget.ToolCalls,
            rows, skippedList, new ScanStore.ReviewRecord(fetched.MergeBase, configHash, plan.Kind, note, outcomes, summaryItems), ct);
        if (!saved) return; // superseded while reviewing

        var fresh2 = (await scans.GetAsync(scan.Id, ct))!;
        try
        {
            // Publishing is tied to shutdown only: a timeout or a supersede check must not leave threads half posted.
            await publisher.PublishAsync(fresh2, repo, again, shutdown);
        }
        catch (OperationCanceledException) when (shutdown.IsCancellationRequested) { throw; }
        catch (Exception e)
        {
            log.LogError(e, "publishing scan {Id} failed", scan.Id);
            await scans.MarkPublishFailedAsync(scan.Id, "could not publish the results to Azure DevOps", CancellationToken.None);
            await TryPostErrorAsync(fresh2, "could not publish the results");
        }
        notifier.ScanEnded(scan.Id);
    }

    /// <summary>
    /// Picks the earlier findings the model is asked about: open, not waived, still judgeable, and either the PR changed since they
    /// were last seen or a person resolved their thread (a claim that has to be verified). Also returns which findings may be
    /// closed as fixed, and the PR files that changed since.
    /// </summary>
    private async Task<(List<FindingRow> ToCheck, HashSet<long> ChangedSince, List<string> ChangedFiles)> SelectChecksAsync(
        string repoId, ScanRow scan, IReadOnlyList<FindingRow> earlier, DiffView view, IReadOnlySet<string> prPaths, CancellationToken ct)
    {
        Dictionary<string, HashSet<string>?> diffs = [];
        HashSet<long> changedSince = [];
        HashSet<string> changedFiles = new(StringComparer.Ordinal);
        List<FindingRow> toCheck = [];
        foreach (var e in earlier.Where(e => e.State == FindingState.Open && !e.Waived))
        {
            var inPr = view.ChangedPaths.Contains(e.File);
            if (inPr && view.SkippedPaths.Contains(e.File)) continue; // cannot be judged
            if (!inPr && e.Anchored) continue; // the file left the PR: closed without asking

            bool changed;
            if (e.LastSeenCommit.Length == 0) changed = true;
            else
            {
                if (!diffs.TryGetValue(e.LastSeenCommit, out var paths))
                    diffs[e.LastSeenCommit] = paths = await git.ChangedPathsBetweenAsync(repoId, e.LastSeenCommit, scan.SourceCommit, ct);
                // Unknown (the old commit is gone, e.g. after a force push) counts as changed.
                var touched = paths?.Where(prPaths.Contains).ToList();
                changed = touched is null || touched.Count > 0;
                if (touched is not null) changedFiles.UnionWith(touched);
            }
            if (changed) changedSince.Add(e.Id);
            if (changed || e.ThreadStatus is "closed" or "fixed") toCheck.Add(e);
        }
        return (toCheck, changedSince, changedFiles.Order(StringComparer.Ordinal).ToList());
    }

    /// <summary>The summary of the whole PR: entries of files that were not reviewed again come from the earlier scan, the rest from this review.</summary>
    private async Task<List<SummaryItem>> BuildSummaryItemsAsync(ScanRow scan, ReviewPlan plan, ReviewResult review, IReadOnlyList<ScanFile> outcomes, CancellationToken ct)
    {
        IReadOnlyList<SummaryItem> earlier = [];
        if (plan.Kind == ReviewPlan.Incremental && await scans.PreviousFinishedAsync(scan.RepoId, scan.PrId, scan.Id, ct) is { } prev)
            earlier = await scans.SummaryItemsAsync(prev.Id, ct);
        var carried = outcomes.Where(o => o.Outcome == FileOutcome.Carried).Select(o => o.Path).ToHashSet(StringComparer.Ordinal);
        return PrSummary.Combine(earlier, carried, review);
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
            await publisher.PublishAsync(scan, repo, pr, ct);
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
        if (changed) { await TryPostErrorAsync(scan, message); notifier.ScanEnded(scan.Id); }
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
            var desc = "PR scan error: " + message;
            await ado.SetStatusAsync(repo.Id, scan.PrId, "error", desc.Length > 250 ? desc[..250] : desc, publisher.ReportUrl(scan.Id), (int?)scan.IterationId, cts.Token);
        }
        catch (Exception e)
        {
            log.LogWarning("could not post the error status for scan {Id}: {Type}", scan.Id, e.GetType().Name);
        }
    }
}
