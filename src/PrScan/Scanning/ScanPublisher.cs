using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Data;
using PrScan.Options;
using PrScan.Scanners;

namespace PrScan.Scanning;

/// <summary>
/// Posts the result: finding threads, the summary comment, and the final status last. Restartable: every thread
/// carries a fingerprint property, so a thread whose id was never saved is found again instead of duplicated.
/// </summary>
public sealed class ScanPublisher(
    IAdoClient ado, BotIdentity self, ThreadSync sync, ScanStore scans, FindingStore findings, ScannerRunner runner,
    IOptions<PrScanOptions> options, ILogger<ScanPublisher> log)
{
    public string ReportUrl(long scanId) => options.Value.PublicBaseUrl.TrimEnd('/') + "/scans/" + scanId;

    /// <summary>Posts threads, replies, the summary and the final status. Safe to run again after a crash: nothing is posted twice.</summary>
    public async Task PublishAsync(ScanRow scan, RepoRow repo, AdoPullRequest pr, CancellationToken ct)
    {
        var ourId = await self.GetAsync(ct);
        var threads = (await ado.ListThreadsAsync(repo.Id, pr.PullRequestId, ct)).Where(t => BotIdentity.IsOurs(t, ourId)).ToList();
        var rows = await sync.SyncAsync(repo.Id, pr.PullRequestId, await findings.ListForPrAsync(repo.Id, pr.PullRequestId, ct), threads, ct);

        var iteration = scan.IterationId is { } it ? (int)it : await LatestIterationAsync(repo.Id, pr.PullRequestId, ct);
        var changeIds = await ChangeIdsAsync(repo.Id, pr.PullRequestId, iteration, ct);

        var noComment = QualityCap.Suppressed(rows, threads, options.Value.Scan.MaxQualityComments);
        foreach (var row in rows)
        {
            ct.ThrowIfCancellationRequested();
            if (noComment.Contains(row.Id)) continue; // quality findings over the cap are only in the report
            await PublishFindingAsync(scan, repo, pr, row, threads, changeIds, iteration, ourId, ct);
        }

        // Re-read so the summary and gate see thread ids and waivers as they are now.
        rows = await findings.ListForPrAsync(repo.Id, pr.PullRequestId, ct);
        var failed = Gate.Fails(rows, repo.Gate, repo.QualityGate);
        await PublishSummaryAsync(scan, repo, pr, rows, failed, threads, ct);

        // The final status comes last: nothing above can leave a "succeeded" behind a failed publish.
        var status = failed ? ScanStatus.Failed : ScanStatus.Succeeded;
        await scans.SetGateAsync(scan.Id, status, status, ct);
        if (scan.Trial)
            // The stored result stays the real one; only the status the PR sees is always succeeded. The value that counts is the one the scan ran with.
            await PostStatusAsync(scan, repo, pr, ScanStatus.Succeeded, DescribeTrial(rows, repo.Gate, failed, repo.QualityGate), iteration, ct, stored: status);
        else
            await PostStatusAsync(scan, repo, pr, status, Describe(rows, repo.Gate, failed, scan.Checks ?? runner.WhatRan(repo), repo.QualityGate), iteration, ct);
        await scans.SetPublishedAsync(scan.Id, ct);
    }

    /// <summary>Posts the status for a stored result; shared with the gate refresh that runs without the AI.</summary>
    // stored: what is remembered as the last result when it differs from the status that was posted (trial mode), so the gate refresh compares like with like.
    public async Task PostStatusAsync(ScanRow scan, RepoRow repo, AdoPullRequest pr, string state, string description, int? iteration, CancellationToken ct, string? stored = null)
    {
        await ado.SetStatusAsync(repo.Id, pr.PullRequestId, state, Trim(description, 250), ReportUrl(scan.Id), iteration, ct);
        var ps = await scans.GetPrStateAsync(repo.Id, pr.PullRequestId, ct);
        await scans.SavePrStateAsync(ps with { LastStatus = stored ?? state, LastStatusCommit = scan.SourceCommit }, ct);
    }

    /// <summary>The status text in trial mode: n counts the findings that gate, the same way the gate counts them.</summary>
    public static string DescribeTrial(IReadOnlyList<FindingRow> rows, string gate, bool failed, bool qualityGate = false) =>
        failed ? $"Trial: would have failed ({rows.Count(r => Gate.Counts(r, gate, qualityGate))} findings)" : "Trial: passed";

    /// <summary>The status text. <paramref name="what"/> says what ran, so a built-in only scan never claims to be AI.</summary>
    public static string Describe(IReadOnlyList<FindingRow> rows, string gate, bool failed, string what, bool qualityGate = false)
    {
        var open = OpenRows(rows).ToList();
        if (!failed) return open.Count == 0 ? $"PR scan passed ({what}): no open findings" : $"PR scan passed ({what}): {open.Count} open finding(s) below the {gate} gate";
        var min = Severities.Rank(gate);
        var counts = Severities.All.Where(s => Severities.Rank(s) >= min)
            .Select(s => (s, n: open.Count(r => r.Severity == s && Gate.Counts(r, gate, qualityGate)))).Where(x => x.n > 0)
            .Select(x => $"{x.n} {x.s}");
        return $"PR scan failed ({what}): {string.Join(", ", counts)} (gate: {gate} or higher)";
    }

    private static IEnumerable<FindingRow> OpenRows(IEnumerable<FindingRow> rows) => rows.Where(r => r.State == FindingState.Open && !r.Waived && !r.Existing);

    private async Task PublishFindingAsync(ScanRow scan, RepoRow repo, AdoPullRequest pr, FindingRow row, List<AdoThread> threads,
        Dictionary<string, int> changeIds, int iteration, string ourId, CancellationToken ct)
    {
        var prId = pr.PullRequestId;
        // Problems that were already in the file are only counted in the summary: no comment, no thread.
        if (row.Existing) return;
        // Rejected by the second check: no thread, ever. The report lists it so a wrong rejection can be noticed.
        if (row.State == FindingState.Rejected) return;
        if (row.State == FindingState.Fixed)
        {
            var switchedOff = row.Reason == BuiltInReconciler.SwitchedOff;
            var closeAs = switchedOff ? "closed" : "fixed";
            if (row.ThreadId is { } tid && row.ThreadStatus is not ("fixed" or "closed" or "wontFix" or "byDesign"))
            {
                await ado.SetThreadStatusAsync(repo.Id, prId, (int)tid, closeAs, ct);
                await findings.UpdateThreadStateAsync(row with { ThreadStatus = closeAs }, ct);
            }
            if (row is { ThreadId: { } fixedThread, FixedCommit: { } fixedIn })
                await EnsureReplyAsync(repo, prId, threads, row, (int)fixedThread, $"fixed:{row.Id}:{fixedIn}", ourId,
                    (switchedOff ? "Closed" : "Fixed") + $" in commit {Short(fixedIn)}: {MarkdownSanitizer.Neutralize(row.Reason ?? "the problem is gone")}", ct);
            return;
        }

        var inline = row.Anchored && changeIds.ContainsKey("/" + row.File);
        var content = Content(row, scan, inline);
        var hash = Hash(content);
        if (row.ThreadId is { } existing && row.CommentId is { } cid)
        {
            var current = row;
            if (row.RenderedHash != hash)
            {
                await ado.UpdateCommentAsync(repo.Id, prId, (int)existing, (int)cid, content, ct);
                current = row with { RenderedHash = hash };
                await findings.UpdateThreadStateAsync(current, ct);
            }
            await ReopenAsync(repo, prId, current, threads, ourId, ct);
            return;
        }
        if (row.Waived) return;

        // A thread that exists but was never saved (crash, lost database) is adopted, not duplicated.
        var found = threads.FirstOrDefault(t => t.Prop(ThreadSync.KindProp) == "finding" && t.Prop(ThreadSync.FingerprintProp) == row.Fingerprint);
        if (found is null)
        {
            if (!inline) log.LogInformation("finding {Id} gets a PR-level thread (no inline position)", row.Id);
            // Inline when the line is on a changed file; otherwise a PR-level thread, so people can still discuss and waive it.
            NewThreadPosition? position = inline ? new NewThreadPosition("/" + row.File, row.Line, changeIds["/" + row.File], iteration) : null;
            var props = new Dictionary<string, string> { [ThreadSync.FingerprintProp] = row.Fingerprint, [ThreadSync.KindProp] = "finding" };
            found = await CreateOnceAsync(repo, prId, content, position, props, "active", row.Fingerprint, "finding", threads, ct);
        }
        var comment = found.Comments?.FirstOrDefault();
        if (comment is null) throw new AdoException("Azure DevOps returned a thread without a comment");
        // Saved at once: from here on the id survives a crash.
        await findings.SetThreadAsync(row.Id, found.Id, comment.Id, hash, ct);
        await ReopenAsync(repo, prId, row with { ThreadId = found.Id, CommentId = comment.Id, RenderedHash = hash }, threads, ourId, ct);
    }

    /// <summary>
    /// A person resolved the thread and a scan verified the problem is still there: reopen it once and say why. The reply carries a
    /// marker, so a restart or a second publish finds it and does nothing; an already active thread is not touched.
    /// </summary>
    private async Task ReopenAsync(RepoRow repo, int prId, FindingRow row, List<AdoThread> threads, string ourId, CancellationToken ct)
    {
        if (row is not { State: FindingState.Open, ThreadId: { } tid, ReopenCommit: { } commit } || row.Waived) return;
        var key = $"reopen:{row.Id}:{row.ReopenKind ?? "resolved"}:{commit}";
        var thread = threads.FirstOrDefault(t => t.Id == tid);
        if (thread is null || row.LastReplyKey == key || HasReply(thread, key, ourId)) return;
        if (thread.Status is "closed" or "fixed")
        {
            await ado.SetThreadStatusAsync(repo.Id, prId, thread.Id, "active", ct);
            await findings.UpdateThreadStateAsync(row with { ThreadStatus = "active" }, ct);
        }
        var what = row.ReopenKind == "returned" ? "this problem came back in" : "this problem is still present in";
        await EnsureReplyAsync(repo, prId, threads, row, thread.Id, key, ourId,
            $"Reopened: {what} commit {Short(commit)}. {MarkdownSanitizer.Neutralize(row.Reason ?? "")}".TrimEnd(), ct);
    }

    private static string Marker(string key) => $"<!-- prscan:reply:{key} -->";

    private static bool HasReply(AdoThread thread, string key, string ourId) =>
        thread.Comments?.Any(c => c.Author?.Id == ourId && c.Content?.Contains(Marker(key), StringComparison.Ordinal) == true) == true;

    /// <summary>
    /// Posts a reply unless it was posted before: either a comment of ours with the same marker is in the thread, or the key is stored
    /// on the finding. The stored key covers a deleted reply, which Azure DevOps returns without its content (and marker).
    /// </summary>
    private async Task EnsureReplyAsync(RepoRow repo, int prId, List<AdoThread> threads, FindingRow row, int threadId, string key, string ourId, string text, CancellationToken ct)
    {
        var thread = threads.FirstOrDefault(t => t.Id == threadId);
        if (thread is null || row.LastReplyKey == key || HasReply(thread, key, ourId)) return;
        var content = text + "\n\n<sub>PR scan</sub>\n" + Marker(key);
        try { await ado.AddCommentAsync(repo.Id, prId, threadId, content, ct); }
        catch (AdoException e) when (e.Transient)
        {
            // The POST may have worked even though the answer was lost: look for the marker before posting again.
            var again = (await ado.ListThreadsAsync(repo.Id, prId, ct)).FirstOrDefault(t => t.Id == threadId);
            if (again is not null && HasReply(again, key, ourId)) { await findings.SetReplyKeyAsync(row.Id, key, ct); return; }
            await ado.AddCommentAsync(repo.Id, prId, threadId, content, ct);
        }
        await findings.SetReplyKeyAsync(row.Id, key, ct);
        thread.Comments?.Add(new AdoComment(int.MaxValue - (thread.Comments.Count), content, new AdoIdentity(ourId, null, null), "text", false));
    }

    private static string Short(string commit) => commit[..Math.Min(8, commit.Length)];

    private async Task<AdoThread> CreateOnceAsync(RepoRow repo, int prId, string content, NewThreadPosition? pos,
        Dictionary<string, string> props, string status, string fingerprint, string kind, List<AdoThread> threads, CancellationToken ct)
    {
        try
        {
            var t = await ado.CreateThreadAsync(repo.Id, prId, content, pos, props, status, ct);
            threads.Add(t);
            return t;
        }
        catch (AdoException e) when (e.Transient)
        {
            // The POST may have worked even though the answer was lost: look before creating again.
            var ourId = await self.GetAsync(ct);
            var again = (await ado.ListThreadsAsync(repo.Id, prId, ct)).Where(x => BotIdentity.IsOurs(x, ourId)).ToList();
            var hit = again.FirstOrDefault(x => x.Prop(ThreadSync.KindProp) == kind && x.Prop(ThreadSync.FingerprintProp) == fingerprint);
            if (hit is not null) { threads.Add(hit); return hit; }
            var t = await ado.CreateThreadAsync(repo.Id, prId, content, pos, props, status, ct);
            threads.Add(t);
            return t;
        }
    }

    private async Task PublishSummaryAsync(ScanRow scan, RepoRow repo, AdoPullRequest pr, IReadOnlyList<FindingRow> rows, bool failed,
        List<AdoThread> threads, CancellationToken ct)
    {
        var prId = pr.PullRequestId;
        var skippedList = await scans.SkippedAsync(scan.Id, ct);
        var notScanned = skippedList.Count(x => x.Reason.StartsWith("not scanned by", StringComparison.Ordinal));
        var notChecked = skippedList.Count(x => x.Reason.StartsWith("not checked by", StringComparison.Ordinal));
        var content = SummaryContent(scan, repo, rows, failed, notScanned, notChecked);
        var ps = await scans.GetPrStateAsync(repo.Id, prId, ct);
        var thread = ps.SummaryThreadId is { } id ? threads.FirstOrDefault(t => t.Id == id) : null;
        thread ??= threads.FirstOrDefault(t => t.Prop(ThreadSync.KindProp) == "summary");
        if (thread is null)
        {
            var props = new Dictionary<string, string> { [ThreadSync.KindProp] = "summary", [ThreadSync.FingerprintProp] = "summary" };
            // Closed from the start, so the summary never blocks a "resolve all comments" policy.
            thread = await CreateOnceAsync(repo, prId, content, null, props, "closed", "summary", "summary", threads, ct);
            var c = thread.Comments?.FirstOrDefault() ?? throw new AdoException("Azure DevOps returned a thread without a comment");
            await scans.SavePrStateAsync(ps with { SummaryThreadId = thread.Id, SummaryCommentId = c.Id }, ct);
            return;
        }
        var commentId = thread.Comments?.FirstOrDefault()?.Id ?? throw new AdoException("summary thread has no comment");
        await ado.UpdateCommentAsync(repo.Id, prId, thread.Id, commentId, content, ct);
        await scans.SavePrStateAsync(ps with { SummaryThreadId = thread.Id, SummaryCommentId = commentId }, ct);
    }

    private string SummaryContent(ScanRow scan, RepoRow repo, IReadOnlyList<FindingRow> rows, bool failed, int notScanned, int notChecked)
    {
        var open = OpenRows(rows).ToList();
        var sb = new StringBuilder();
        sb.Append(failed ? "## PR scan: FAILED" : "## PR scan: passed").Append(scan.Trial && failed ? " (trial)\n\n" : "\n\n");
        if (scan.Trial)
            sb.Append("**Trial mode is on** for this repository: the status posted to the pull request is always succeeded, so this result does not block the PR.\n\n");
        foreach (var w in scan.WarningList) sb.Append("**Warning:** ").Append(MarkdownSanitizer.Neutralize(w)).Append("\n\n");
        foreach (var i in scan.InfoList) sb.Append("**Note:** ").Append(MarkdownSanitizer.Neutralize(i)).Append("\n\n");
        sb.Append($"Checks that ran: {scan.Checks ?? runner.WhatRan(repo)}.\n\n");
        sb.Append($"The gate fails the PR on an open finding of severity **{repo.Gate}** or higher.\n\n");
        sb.Append("| Severity | Open |\n|---|---|\n");
        foreach (var s in Severities.All) sb.Append($"| {s} | {open.Count(r => r.Severity == s)} |\n");
        var waived = rows.Count(r => r.State == FindingState.Open && r.Waived);
        var fixedN = rows.Count(r => r.State == FindingState.Fixed && !r.Existing);
        sb.Append($"\nWaived: {waived}. Fixed: {fixedN}.\n\n");
        var capped = QualityCap.WithoutComment(rows).Count();
        var existing = rows.Count(r => r.State == FindingState.Open && r.Existing && !r.Waived);
        if (existing > 0)
            sb.Append($"Existing problems in touched files (report only, not counted by the gate): {existing}. See the report.\n\n");
        if (capped > 0)
            sb.Append($"Quality findings without a comment: {capped}. At most {options.Value.Scan.MaxQualityComments} quality comments are posted per pull request, the most serious first; the others are only in the report.\n\n");
        if (notChecked > 0)
            sb.Append($"Dependency items not checked: {notChecked} (for example a version that cannot be compared). The report lists them.\n\n");
        var rejected = rows.Count(r => r.State == FindingState.Rejected && r.LastScanId == scan.Id);
        if (rejected > 0)
            sb.Append($"Rejected by the second check: {rejected} critical or high finding(s) of the AI review. They have no comment and do not count in the gate. The check can be wrong, so please read them in the [report]({ReportUrl(scan.Id)}).\n\n");
        if (notScanned > 0)
            sb.Append($"Not fully scanned by the built-in checks: {notScanned} file(s), because of a size limit or an unreadable file. The report lists them.\n\n");

        if (!string.IsNullOrWhiteSpace(scan.ReviewKind))
            sb.Append($"Review: **{scan.ReviewKind}**. {MarkdownSanitizer.Neutralize(scan.ReviewNote ?? "")}\n\n");
        if (!string.IsNullOrWhiteSpace(scan.Summary)) sb.Append(MarkdownSanitizer.Neutralize(scan.Summary)).Append("\n\n");

        // Every open finding normally has a thread; only one that could not get one is told here.
        var loose = open.Where(r => r.ThreadId is null && !(r.Category == Gate.QualityCategory && !r.Waived)).ToList();
        if (loose.Count > 0)
        {
            sb.Append("### Findings without a thread\n\n");
            foreach (var r in loose)
                sb.Append($"- **{r.Severity} / {r.Category}** `{CodeSafe(r.File)}:{r.Line}`: {MarkdownSanitizer.Neutralize(r.Title)}\n  {MarkdownSanitizer.Neutralize(OneLine(r.Body, 600))}\n");
            sb.Append('\n');
        }
        sb.Append($"[Open the full report]({ReportUrl(scan.Id)})\n\n");
        sb.Append($"<sub>Commit {scan.SourceCommit[..Math.Min(8, scan.SourceCommit.Length)]}");
        if (scan.Provider is not null) sb.Append($" reviewed with {CodeSafe(scan.Provider)} / {CodeSafe(scan.Model ?? "")}");
        sb.Append("</sub>");
        return sb.ToString();
    }

    private string Content(FindingRow r, ScanRow scan, bool inline)
    {
        var sb = new StringBuilder();
        if (!inline) sb.Append($"`{CodeSafe(r.File)}:{r.Line}`").Append(r.Anchored ? "\n\n" : " (not on a changed line)\n\n");
        sb.Append($"**{r.Severity.ToUpperInvariant()} / {r.Category}**: {MarkdownSanitizer.Neutralize(r.Title)}\n\n");
        sb.Append(MarkdownSanitizer.Neutralize(r.Body)).Append("\n\n");
        if (!string.IsNullOrWhiteSpace(r.Suggestion))
            sb.Append("**Suggested fix**\n\n").Append(MarkdownSanitizer.Neutralize(r.Suggestion)).Append("\n\n");
        sb.Append($"<sub>PR scan ({(r.IsBuiltIn ? "built-in check " + CodeSafe(r.RuleId) : "AI review")}), [report]({ReportUrl(scan.Id)})</sub>");
        return sb.ToString();
    }

    // The report link changes with every scan, so it stays out of the hash: otherwise every re-scan would edit every comment.
    private static string Hash(string content) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(System.Text.RegularExpressions.Regex.Replace(content, @"\(https?://[^)]*/scans/\d+\)", "(report)"))));

    private async Task<int> LatestIterationAsync(string repoId, int prId, CancellationToken ct)
    {
        var its = await ado.ListIterationsAsync(repoId, prId, ct);
        return its.Count == 0 ? 1 : its.Max(i => i.Id);
    }

    private async Task<Dictionary<string, int>> ChangeIdsAsync(string repoId, int prId, int iteration, CancellationToken ct)
    {
        var map = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var c in await ado.GetIterationChangesAsync(repoId, prId, iteration, ct))
            if (c.Item?.Path is { } p && (c.ChangeTrackingId ?? c.ChangeId) is { } id) map[p] = id;
        return map;
    }

    private static string CodeSafe(string s) => s.Replace("`", "'").Replace("\n", " ");
    private static string OneLine(string s, int max) { s = s.ReplaceLineEndings(" "); return s.Length <= max ? s : s[..max] + "..."; }
    private static string Trim(string s, int max) => s.Length <= max ? s : s[..max];
}
