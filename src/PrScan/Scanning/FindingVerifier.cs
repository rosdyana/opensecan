using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Scanners;

namespace PrScan.Scanning;

public sealed record AiReconcileInput(
    long ScanId, string RepoId, int PrId, string Commit, IReadOnlyList<FindingRow> EarlierAi, IReadOnlyList<AnchoredFinding> Found,
    IReadOnlyDictionary<long, CheckVerdict> Verdicts, IReadOnlySet<long> ChangedSince, DiffView View, IReadOnlyList<DiffFile> Files,
    IReadOnlySet<string> CarriedPaths, ILlmProvider Provider, ScanBudget Budget);

/// <param name="Rows">The AI rows of the scan: reconciled, with rejected findings marked and earlier rejected findings carried over.</param>
/// <param name="Note">Something the report has to say about the second check, or empty.</param>
public sealed record AiReconcileResult(List<FindingRow> Rows, string Note);

/// <summary>
/// The second check (F69): every new critical or high AI finding is given to a separate session that tries to disprove it. The answer
/// is only advice that can lower a finding to "rejected": anything missing, invalid or failed leaves it confirmed, and a failure of the
/// check never fails a scan whose review worked.
/// </summary>
public sealed class FindingVerifier(GitService git, ILogger<FindingVerifier> log)
{
    public const int MaxPerGroup = 5, HunkWindow = 14, MaxHunkChars = 4000;

    private sealed record Rejection(string Reason, string EvidenceFile, int EvidenceLine);

    public async Task<AiReconcileResult> ReconcileAsync(AiReconcileInput i, CancellationToken ct)
    {
        var (remaining, kept) = await SplitRejectedAsync(i, ct);
        // Rejected rows are in EarlierAi on purpose: the reconciler ignores them by state but keeps their fingerprints taken.
        var rows = Reconciler.Reconcile(i.ScanId, i.RepoId, i.PrId, i.Commit, i.EarlierAi, remaining, i.Verdicts, i.ChangedSince, i.View);

        // New means what the reconciler made a new row of: it matched no open, waived or fixed row, so it has no thread and no history.
        List<(int Index, FindingRow Row)> candidates = [.. rows.Select((r, n) => (n, r))
            .Where(x => x.r is { Id: 0, State: FindingState.Open } && !x.r.IsBuiltIn && Severities.Rank(x.r.Severity) >= Severities.Rank("high"))];
        var note = "";
        if (candidates.Count > 0)
        {
            var (rejected, notChecked) = await VerifyAsync(i, candidates.Select((c, n) => new VerifyItem(n + 1, c.Row.File, c.Row.Line, c.Row.Severity, c.Row.Category, c.Row.Title, c.Row.Body,
                HunkAround(i.Files, c.Row))).ToList(), ct);
            foreach (var (key, r) in rejected)
            {
                var (index, row) = candidates[key - 1];
                rows[index] = row with { State = FindingState.Rejected, Reason = $"{r.Reason} (evidence: {r.EvidenceFile}:{r.EvidenceLine})" };
            }
            if (notChecked > 0)
                note = $"{notChecked} critical or high finding(s) could not be double-checked and stay as reported.";
        }
        rows.AddRange(kept);
        return new AiReconcileResult(rows, note);
    }

    private async Task<(Dictionary<int, Rejection> Rejected, int NotChecked)> VerifyAsync(AiReconcileInput i, List<VerifyItem> items, CancellationToken ct)
    {
        if (i.Budget.TokenLimitReached) return ([], items.Count);
        var reader = git.OpenReader(i.RepoId, i.Commit);
        var groups = items.Chunk(MaxPerGroup).ToList();
        var tasks = groups.Select((g, n) => RunGroupAsync(i, reader, g, n + 1, groups.Count, ct)).ToArray();
        try { await Task.WhenAll(tasks); }
        catch (Exception) { /* a cancellation is handled below; anything else is raised again when its task is read */ }
        // Cancelled, superseded or timed out: the scan stops like it does everywhere else.
        ct.ThrowIfCancellationRequested();

        Dictionary<int, Rejection> rejected = [];
        var notChecked = 0;
        foreach (var t in tasks)
        {
            // RunGroupAsync catches what a failed check can throw; anything else is a bug and must not be hidden.
            var (r, failed) = await t;
            foreach (var (k, v) in r) rejected[k] = v;
            notChecked += failed;
        }
        return (rejected, notChecked);
    }

    private async Task<(Dictionary<int, Rejection> Rejected, int Failed)> RunGroupAsync(AiReconcileInput i, ICodeReader reader, VerifyItem[] group, int index, int count, CancellationToken ct)
    {
        try
        {
            ct.ThrowIfCancellationRequested();
            if (i.Budget.TokenLimitReached) return ([], group.Length);
            var asked = group.Select(g => g.Id).ToHashSet();
            var user = Prompts.VerifyUser(Prompts.NewDelimiterId(), index, count, group);
            var session = i.Provider.Start(Prompts.VerifySystem(), ReviewTools.VerifyDefinitions);
            var verdicts = await ToolLoop.RunAsync(new LoopSpec<Dictionary<int, VerifyVerdict>>(session, user, ReviewTools.SubmitVerificationName,
                json => VerifyValidator.Validate(json, asked), reader, i.Budget, i.Provider.Limits), ct);

            Dictionary<int, Rejection> rejected = [];
            foreach (var (id, v) in verdicts.OrderBy(x => x.Key))
            {
                if (v.Verdict != VerifyVerdicts.Rejected) continue;
                // A rejection needs evidence that exists: a real file of the commit with that line. Otherwise the finding stays.
                if (v.EvidenceFile is not { Length: > 0 } file || v.EvidenceLine is not { } line || v.Reason.Length == 0) continue;
                if ((await reader.ReadFileAsync(file, line, line, ct)).IsError) continue;
                rejected[id] = new Rejection(SecretRedactor.Redact(v.Reason), file, line);
            }
            return (rejected, 0);
        }
        catch (Exception e) when (e is ScanFailedException or LlmException or GitException && !ct.IsCancellationRequested)
        {
            // A failed check never changes a finding and never fails the scan.
            log.LogWarning("second check {Index}/{Count} failed: {Message}", index, count, e.Message);
            return ([], group.Length);
        }
    }

    /// <summary>The diff lines around a finding, so the second check starts from the same code the review saw.</summary>
    private static string HunkAround(IReadOnlyList<DiffFile> files, FindingRow f)
    {
        var hunk = files.Where(d => d.Path == f.File).SelectMany(d => d.Hunks).FirstOrDefault(h => h.ContainsNewLine(f.Line));
        if (hunk is null) return "(the finding is not on a changed line; read the file)";
        var at = hunk.Lines.FindIndex(l => l.NewLine == f.Line);
        var from = Math.Max(0, at - HunkWindow);
        var to = Math.Min(hunk.Lines.Count, at + HunkWindow + 1);
        var text = DiffParser.RenderHunk(hunk with { Lines = hunk.Lines.GetRange(from, to - from) });
        return text.Length > MaxHunkChars ? text[..MaxHunkChars] + "\n[cut]" : text;
    }

    /// <summary>
    /// Rejected rows of earlier scans. A finding the review reports again with the same fingerprint, on a file that did not change since the
    /// row was last seen, is not verified again and the row stays. A row of a file that was not reviewed again is carried over. Anything else
    /// is dropped from this scan: a changed file gets a fresh look, and a rejected row is never adopted by or merged into another finding.
    /// </summary>
    private async Task<(List<AnchoredFinding> Remaining, List<FindingRow> Kept)> SplitRejectedAsync(AiReconcileInput i, CancellationToken ct)
    {
        var rejected = i.EarlierAi.Where(r => r.State == FindingState.Rejected).OrderByDescending(r => r.Id).ToList();
        if (rejected.Count == 0) return ([.. i.Found], []);

        Dictionary<string, HashSet<string>?> diffs = [];
        async Task<bool> UnchangedAsync(FindingRow r)
        {
            if (r.LastSeenCommit.Length == 0) return false;
            if (!diffs.TryGetValue(r.LastSeenCommit, out var paths))
                diffs[r.LastSeenCommit] = paths = await git.ChangedPathsBetweenAsync(i.RepoId, r.LastSeenCommit, i.Commit, ct);
            return paths is not null && !paths.Contains(r.File); // unknown (the old commit is gone) counts as changed
        }

        List<AnchoredFinding> remaining = [];
        List<FindingRow> kept = [];
        HashSet<long> used = [];
        foreach (var n in i.Found)
        {
            // One that names an earlier open finding is that finding, not a rejected one.
            FindingRow? hit = null;
            if (n.Raw.KnownId is null)
                foreach (var r in rejected.Where(r => !used.Contains(r.Id) && r.File == n.Raw.File && (r.Fingerprint == n.Fingerprint || BaseFingerprint(r) == n.Fingerprint)))
                    if (await UnchangedAsync(r)) { hit = r; break; }
            if (hit is null) { remaining.Add(n); continue; }
            used.Add(hit.Id);
            kept.Add(hit with { LastScanId = i.ScanId, LastSeenCommit = i.Commit });
        }
        foreach (var r in rejected.Where(r => !used.Contains(r.Id) && i.CarriedPaths.Contains(r.File)))
            if (await UnchangedAsync(r)) kept.Add(r with { LastScanId = i.ScanId, LastSeenCommit = i.Commit });
        return (remaining, [.. kept.OrderBy(r => r.Id)]);
    }

    /// <summary>The fingerprint the anchoring step makes for this finding's problem, without the number the reconciler adds on a collision.</summary>
    private static string BaseFingerprint(FindingRow r) =>
        Anchoring.Fingerprint(r.File, r.Category, r.Anchored ? r.LineText : "title:" + Anchoring.NormalizeLine(r.Title));
}
