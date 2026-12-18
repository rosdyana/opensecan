using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>Runs the built-in scanners that are switched on for a repository, side by side, each with its own timeout.</summary>
public sealed class ScannerRunner(IEnumerable<IScanner> scanners, GitService git, IOptions<PrScanOptions> options, TimeProvider time, ILogger<ScannerRunner> log)
{
    private readonly IReadOnlyList<IScanner> _all = [.. scanners];

    public IReadOnlyList<IScanner> Enabled(RepoRow repo)
    {
        var off = repo.DisabledScannerSet;
        return [.. _all.Where(s => !off.Contains(s.Id))];
    }

    /// <summary>Names of what ran, for statuses and comments: the enabled scanners and, unless built-in only, the AI review.</summary>
    public string WhatRan(RepoRow repo)
    {
        var labels = Enabled(repo).Select(s => s.Label).ToList();
        if (!repo.BuiltInOnly) labels.Add("AI review");
        return labels.Count == 0 ? "no checks switched on" : string.Join(", ", labels);
    }

    public async Task<BuiltInRun> RunAsync(RepoRow repo, string repoId, FetchedPr fetched, IReadOnlyList<ChangedFile> changes, CancellationToken ct, RulesFile? rules = null)
    {
        var enabled = Enabled(repo);
        if (enabled.Count == 0) return BuiltInRun.None;

        var o = options.Value.Scan;
        var input = new ScanInput(changes, new ScanFileLoader(git, repoId, fetched.MergeBase, fetched.SourceSha, o, ct), o, new ScanSource(git, repoId, fetched.MergeBase, fetched.SourceSha), rules?.IgnorePaths);
        var timeout = TimeSpan.FromSeconds(o.ScannerTimeoutSeconds);
        using var siblings = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var tasks = enabled.Select(s => RunOneAsync(s, input, timeout, siblings, ct)).ToArray();
        try { await Task.WhenAll(tasks); }
        catch (Exception) { /* inspected below, in scanner order */ }

        var failure = tasks.Where(t => t.IsFaulted).Select(t => t.Exception!.InnerException!).FirstOrDefault(e => e is not OperationCanceledException);
        if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        ct.ThrowIfCancellationRequested();

        List<BuiltInFinding> findings = [];
        Dictionary<string, IReadOnlySet<string>> unscanned = [];
        List<Skipped> skipped = [];
        List<string> warnings = [];
        Dictionary<string, Func<string, bool>> keepOpen = [];
        for (var i = 0; i < enabled.Count; i++)
        {
            var r = tasks[i].Result;
            findings.AddRange(BuiltInIdentity.Assign(enabled[i].Id, rules is null ? r.Findings : rules.Apply(enabled[i].Id, r.Findings)));
            unscanned[enabled[i].Id] = r.Unscanned;
            skipped.AddRange(r.Skipped);
            warnings.AddRange(r.Warnings);
            if (r.KeepOpen is not null) keepOpen[enabled[i].Id] = r.KeepOpen;
        }
        return new BuiltInRun(findings, unscanned, enabled.Select(s => s.Id).ToHashSet(StringComparer.Ordinal), skipped, enabled.Select(s => s.Label).ToList())
        {
            Warnings = warnings, KeepOpen = keepOpen,
        };
    }

    private async Task<ScannerResult> RunOneAsync(IScanner s, ScanInput input, TimeSpan timeout, CancellationTokenSource siblings, CancellationToken outer)
    {
        using var timer = new CancellationTokenSource(timeout, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(siblings.Token, timer.Token);
        var task = Task.Run(() => s.ScanAsync(input, linked.Token), CancellationToken.None);
        try
        {
            return await task.WaitAsync(linked.Token);
        }
        catch (OperationCanceledException) when (!outer.IsCancellationRequested && timer.IsCancellationRequested)
        {
            _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted); // never left unobserved
            await siblings.CancelAsync();
            throw new ScanFailedException($"the {s.Label} scanner timed out");
        }
        catch (OperationCanceledException) { throw; }
        catch (ScanFailedException)
        {
            await siblings.CancelAsync();
            throw;
        }
        catch (Exception e)
        {
            // Only the type is logged: a message could carry text from the pull request.
            log.LogWarning("scanner {Scanner} failed: {Type}", s.Id, e.GetType().Name);
            await siblings.CancelAsync();
            throw new ScanFailedException($"the {s.Label} scanner failed");
        }
    }
}
