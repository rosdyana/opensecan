using Microsoft.Data.Sqlite;

namespace PrScan.Data;

public sealed class ScanStore(Db db, TimeProvider time)
{
    private const string Cols = "id, repo_id, pr_id, source_commit, target_ref, title, status, attempt, trigger_kind, provider, model, queued_at, started_at, " +
        "finished_at, summary, error, gate_result, input_tokens, output_tokens, tool_calls, published, iteration_id, requested_by, merge_base, config_hash, review_kind, review_note, checks, warnings, trial";

    internal static ScanRow Map(SqliteDataReader r) => new(
        r.GetInt64(0), r.GetString(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetInt32(7),
        r.GetString(8), r.Str(9), r.Str(10), r.Time(11)!.Value, r.Time(12), r.Time(13), r.Str(14), r.Str(15), r.Str(16),
        r.GetInt64(17), r.GetInt64(18), r.GetInt32(19), r.GetInt32(20) == 1, r.NullableInt64(21), r.Str(22), r.Str(23), r.Str(24), r.Str(25), r.Str(26), r.Str(27), r.Str(28), r.GetInt32(29) == 1);

    private string Now => Sql.Utc(time.GetUtcNow());

    /// <summary>What a finished scan remembers for the next one: how it was reviewed and the blob ids of every file of its diff.</summary>
    public sealed record ReviewRecord(string? MergeBase, string? ConfigHash, string? Kind, string? Note, IReadOnlyList<ScanFile> Files,
        IReadOnlyList<Scanning.SummaryItem>? Summary = null);

    public sealed record EnqueueResult(ScanRow? Scan, IReadOnlyList<long> SupersededRunning);

    /// <summary>
    /// Adds a queued scan unless the latest live scan of the PR (not superseded, not outdated) already has the same source
    /// commit and target branch: then it is a no-op, except a re-scan of a finished scan. Anything else enqueues and supersedes
    /// the queued and running scans of that PR with another identity. Returns the superseded running ids.
    /// </summary>
    public async Task<EnqueueResult> EnqueueAsync(string repoId, int prId, string commit, string targetRef, string title, string trigger,
        bool rescan, string? requestedBy, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(System.Data.IsolationLevel.Serializable, ct);

        // Take the write lock first so two enqueues cannot both pass the check.
        await Sql.ExecAsync(c, "UPDATE scans SET id=id WHERE id=-1", tx: tx, ct: ct);

        var latest = (await Sql.QueryAsync(c,
            "SELECT source_commit, target_ref, status FROM scans WHERE repo_id=$r AND pr_id=$p AND status NOT IN ('superseded','outdated') ORDER BY id DESC LIMIT 1",
            r => (Commit: r.GetString(0), Target: r.GetString(1), Status: r.GetString(2)), [("$r", repoId), ("$p", prId)], tx, ct)).FirstOrDefault();
        if (latest.Commit == commit && latest.Target == targetRef)
        {
            var live = latest.Status is "queued" or "running";
            if (live || !rescan) return new EnqueueResult(null, []);
        }

        var running = await Sql.QueryAsync(c,
            "SELECT id FROM scans WHERE repo_id=$r AND pr_id=$p AND status='running' AND (source_commit<>$c OR target_ref<>$g)",
            r => r.GetInt64(0), [("$r", repoId), ("$p", prId), ("$c", commit), ("$g", targetRef)], tx, ct);
        await Sql.ExecAsync(c,
            "UPDATE scans SET status='superseded', finished_at=$t WHERE repo_id=$r AND pr_id=$p AND status IN ('queued','running') AND (source_commit<>$c OR target_ref<>$g)",
            [("$t", Now), ("$r", repoId), ("$p", prId), ("$c", commit), ("$g", targetRef)], tx, ct);

        var id = await Sql.ScalarAsync<long>(c,
            "INSERT INTO scans (repo_id, pr_id, source_commit, target_ref, title, status, trigger_kind, queued_at, requested_by) VALUES ($r,$p,$c,$g,$t,'queued',$k,$q,$u); SELECT last_insert_rowid();",
            [("$r", repoId), ("$p", prId), ("$c", commit), ("$g", targetRef), ("$t", title), ("$k", trigger), ("$q", Now), ("$u", requestedBy)], tx, ct);
        await tx.CommitAsync(ct);
        return new EnqueueResult(await GetAsync(id, ct), running);
    }

    public async Task<ScanRow?> GetAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM scans WHERE id=$i", Map, [("$i", id)], ct: ct)).FirstOrDefault();
    }

    /// <summary>Atomically takes the oldest queued scan whose PR has nothing running.</summary>
    public async Task<ScanRow?> ClaimNextAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c,
            "UPDATE scans SET status='running', started_at=$t WHERE id=(SELECT s.id FROM scans s WHERE s.status='queued' AND NOT EXISTS " +
            "(SELECT 1 FROM scans x WHERE x.repo_id=s.repo_id AND x.pr_id=s.pr_id AND x.status='running') ORDER BY s.id LIMIT 1) " +
            $"RETURNING {Cols}", Map, [("$t", Now)], ct: ct)).FirstOrDefault();
    }

    public async Task<bool> IsSupersededAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM scans WHERE id=$i AND status='superseded'", [("$i", id)], ct: ct) > 0;
    }

    public async Task<long> CountAsync(string status, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM scans WHERE status=$s", [("$s", status)], ct: ct);
    }

    public async Task SetProviderAsync(long id, string provider, string model, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET provider=$p, model=$m WHERE id=$i", [("$p", provider), ("$m", model), ("$i", id)], ct: ct);
    }

    /// <summary>What ran in this scan (for example "secrets, code rules, AI review"), kept so that later statuses do not describe the settings of today.</summary>
    public async Task SetChecksAsync(long id, string checks, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET checks=$c WHERE id=$i", [("$c", checks), ("$i", id)], ct: ct);
    }

    /// <summary>Warnings of the scanners (one per line). They are about the result, not the process, so they are stored with the scan.</summary>
    public async Task SetWarningsAsync(long id, IReadOnlyList<string> warnings, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET warnings=$w WHERE id=$i",
            [("$w", warnings.Count == 0 ? null : string.Join('\n', warnings.Select(w => w.ReplaceLineEndings(" ")))), ("$i", id)], ct: ct);
    }

    /// <summary>Whether trial mode was on when this scan ran. Stored with the scan, so a later publish does not follow a changed setting.</summary>
    public async Task SetTrialAsync(long id, bool trial, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET trial=$t WHERE id=$i", [("$t", trial ? 1 : 0), ("$i", id)], ct: ct);
    }

    public async Task SetIterationAsync(long id, long iteration, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET iteration_id=$n WHERE id=$i", [("$n", iteration), ("$i", id)], ct: ct);
    }

    /// <summary>Finishes a scan only if it is still running, so a superseded scan cannot overwrite its own status.</summary>
    public async Task<bool> FinishAsync(long id, string status, string? error, string? summary = null, string? gate = null,
        long inTokens = 0, long outTokens = 0, int toolCalls = 0, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c,
            "UPDATE scans SET status=$s, error=$e, summary=$m, gate_result=$g, input_tokens=$a, output_tokens=$b, tool_calls=$k, finished_at=$t " +
            "WHERE id=$i AND status='running'",
            [("$s", status), ("$e", error), ("$m", summary), ("$g", gate), ("$a", inTokens), ("$b", outTokens), ("$k", toolCalls), ("$t", Now), ("$i", id)],
            ct: ct) > 0;
    }

    public async Task SetPublishedAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET published=1 WHERE id=$i", [("$i", id)], ct: ct);
    }

    /// <summary>Marks a finished scan as errored after a publish failure; the findings stay saved.</summary>
    public async Task MarkPublishFailedAsync(long id, string error, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET status='error', error=$e, gate_result=NULL WHERE id=$i", [("$e", error), ("$i", id)], ct: ct);
    }

    public async Task SetGateAsync(long id, string status, string gate, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET status=$s, gate_result=$g WHERE id=$i", [("$s", status), ("$g", gate), ("$i", id)], ct: ct);
    }

    /// <summary>Running scans go back to queued once; a second interruption ends in error. Returns the scans that ended in error.</summary>
    public async Task<List<ScanRow>> RecoverRunningAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        await Sql.ExecAsync(c, "UPDATE scans SET status='queued', attempt=attempt+1, started_at=NULL WHERE status='running' AND attempt<2", tx: tx, ct: ct);
        var dead = await Sql.QueryAsync(c,
            $"UPDATE scans SET status='error', error='interrupted by restart', finished_at=$t WHERE status='running' RETURNING {Cols}",
            Map, [("$t", Now)], tx, ct);
        await tx.CommitAsync(ct);
        return dead;
    }

    public async Task<ScanRow?> LatestForPrAsync(string repoId, int prId, string[]? statuses = null, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        var filter = statuses is null ? "" : $" AND status IN ({string.Join(",", statuses.Select((_, i) => "$s" + i))})";
        (string, object?)[] a = [("$r", repoId), ("$p", prId), .. (statuses ?? []).Select((s, i) => ($"$s{i}", (object?)s))];
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM scans WHERE repo_id=$r AND pr_id=$p{filter} ORDER BY id DESC LIMIT 1", Map, a, ct: ct)).FirstOrDefault();
    }

    /// <summary>The latest scan of the PR before this one that ended with a result or an error. Superseded and outdated scans never reviewed anything.</summary>
    public async Task<ScanRow?> PreviousFinishedAsync(string repoId, int prId, long beforeId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c,
            $"SELECT {Cols} FROM scans WHERE repo_id=$r AND pr_id=$p AND id<$b AND status IN ('succeeded','failed','error') ORDER BY id DESC LIMIT 1",
            Map, [("$r", repoId), ("$p", prId), ("$b", beforeId)], ct: ct)).FirstOrDefault();
    }

    public async Task<List<ScanFile>> FilesAsync(long scanId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, "SELECT path, base_blob, source_blob, outcome FROM scan_files WHERE scan_id=$s ORDER BY path",
            r => new ScanFile(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3)), [("$s", scanId)], ct: ct);
    }

    public async Task<List<Scanning.SummaryItem>> SummaryItemsAsync(long scanId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, "SELECT kind, file, text FROM summary_items WHERE scan_id=$s ORDER BY ord",
            r => new Scanning.SummaryItem(r.GetString(0), r.GetString(1), r.GetString(2)), [("$s", scanId)], ct: ct);
    }

    /// <summary>Finished scans whose results were never fully posted (a crash between saving and publishing).</summary>
    public async Task<List<ScanRow>> ListUnpublishedAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c,
            $"SELECT {Cols} FROM scans s WHERE status IN ('succeeded','failed') AND published=0 " +
            "AND id=(SELECT MAX(x.id) FROM scans x WHERE x.repo_id=s.repo_id AND x.pr_id=s.pr_id) ORDER BY id", Map, ct: ct);
    }

    /// <summary>PRs of a repo with a scan newer than the cutoff; their git refs are kept.</summary>
    public async Task<HashSet<int>> ActivePrIdsSinceAsync(string repoId, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, "SELECT DISTINCT pr_id FROM scans WHERE repo_id=$r AND COALESCE(finished_at, queued_at) >= $s",
            r => r.GetInt32(0), [("$r", repoId), ("$s", Sql.Utc(since))], ct: ct)).ToHashSet();
    }

    public async Task<(List<ScanRow> Items, long Total)> ListAsync(string? repoId, string? status, DateTime? from, DateTime? to,
        int limit, int offset, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        List<string> where = [];
        List<(string, object?)> a = [];
        if (repoId is not null) { where.Add("repo_id=$r"); a.Add(("$r", repoId)); }
        if (status is not null) { where.Add("status=$s"); a.Add(("$s", status)); }
        if (from is not null) { where.Add("queued_at>=$f"); a.Add(("$f", from.Value.ToUniversalTime().ToString("O"))); }
        if (to is not null) { where.Add("queued_at<$t"); a.Add(("$t", to.Value.ToUniversalTime().ToString("O"))); }
        var w = where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where);
        var total = await Sql.ScalarAsync<long>(c, $"SELECT COUNT(*) FROM scans {w}", [.. a], ct: ct);
        var items = await Sql.QueryAsync(c, $"SELECT {Cols} FROM scans {w} ORDER BY id DESC LIMIT $l OFFSET $o", Map,
            [.. a, ("$l", limit), ("$o", offset)], ct: ct);
        return (items, total);
    }

    public async Task<List<SkippedFile>> SkippedAsync(long scanId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, "SELECT path, reason FROM skipped_files WHERE scan_id=$s ORDER BY path",
            r => new SkippedFile(r.GetString(0), r.GetString(1)), [("$s", scanId)], ct: ct);
    }

    public async Task<PrState> GetPrStateAsync(string repoId, int prId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, "SELECT repo_id, pr_id, summary_thread_id, summary_comment_id, last_status, last_status_commit FROM pr_state WHERE repo_id=$r AND pr_id=$p",
            r => new PrState(r.GetString(0), r.GetInt32(1), r.NullableInt64(2), r.NullableInt64(3), r.Str(4), r.Str(5)), [("$r", repoId), ("$p", prId)], ct: ct))
            .FirstOrDefault() ?? new PrState(repoId, prId, null, null, null, null);
    }

    public async Task SavePrStateAsync(PrState s, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c,
            "INSERT INTO pr_state (repo_id, pr_id, summary_thread_id, summary_comment_id, last_status, last_status_commit) VALUES ($r,$p,$t,$c,$ls,$lc) " +
            "ON CONFLICT(repo_id, pr_id) DO UPDATE SET summary_thread_id=$t, summary_comment_id=$c, last_status=$ls, last_status_commit=$lc",
            [("$r", s.RepoId), ("$p", s.PrId), ("$t", s.SummaryThreadId), ("$c", s.SummaryCommentId), ("$ls", s.LastStatus), ("$lc", s.LastStatusCommit)], ct: ct);
    }

    /// <summary>Saves findings, links and skipped files in one transaction together with the scan result.</summary>
    public async Task<bool> SaveResultAsync(long scanId, string status, string? summary, string gate, long inTokens, long outTokens,
        int toolCalls, IReadOnlyList<FindingRow> findings, IReadOnlyList<SkippedFile> skipped, ReviewRecord review, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var ok = await Sql.ExecAsync(c,
            "UPDATE scans SET status=$s, summary=$m, gate_result=$g, input_tokens=$a, output_tokens=$b, tool_calls=$k, finished_at=$t, " +
            "merge_base=$mb, config_hash=$ch, review_kind=$rk, review_note=$rn WHERE id=$i AND status='running'",
            [("$s", status), ("$m", summary), ("$g", gate), ("$a", inTokens), ("$b", outTokens), ("$k", toolCalls), ("$t", Now), ("$i", scanId),
             ("$mb", review.MergeBase), ("$ch", review.ConfigHash), ("$rk", review.Kind), ("$rn", review.Note)], tx, ct) > 0;
        if (!ok) return false;
        foreach (var f in findings)
        {
            var id = await FindingStore.SaveAsync(c, tx, f, ct);
            await Sql.ExecAsync(c, "INSERT OR REPLACE INTO scan_findings (scan_id, finding_id, state) VALUES ($s,$f,$st)",
                [("$s", scanId), ("$f", id), ("$st", f.State)], tx, ct);
        }
        foreach (var f in review.Files)
            await Sql.ExecAsync(c, "INSERT OR REPLACE INTO scan_files (scan_id, path, base_blob, source_blob, outcome) VALUES ($s,$p,$b,$o,$u)",
                [("$s", scanId), ("$p", f.Path), ("$b", f.BaseBlob), ("$o", f.SourceBlob), ("$u", f.Outcome)], tx, ct);
        var ord = 0;
        foreach (var i in review.Summary ?? [])
            await Sql.ExecAsync(c, "INSERT INTO summary_items (scan_id, ord, kind, file, text) VALUES ($s,$o,$k,$f,$t)",
                [("$s", scanId), ("$o", ord++), ("$k", i.Kind), ("$f", i.File), ("$t", i.Text)], tx, ct);
        foreach (var s in skipped)
            await Sql.ExecAsync(c, "INSERT INTO skipped_files (scan_id, path, reason) VALUES ($s,$p,$r)",
                [("$s", scanId), ("$p", s.Path), ("$r", s.Reason)], tx, ct);
        await tx.CommitAsync(ct);
        return true;
    }

    /// <summary>Removes finished scans older than the cutoff, except the newest scan of each PR, and what only they referenced. The audit log is never touched.</summary>
    public async Task<int> DeleteOlderThanAsync(DateTimeOffset cutoff, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
        var cut = Sql.Utc(cutoff);
        const string victims =
            "SELECT s.id FROM scans s WHERE s.status NOT IN ('queued','running') AND COALESCE(s.finished_at, s.queued_at) < $c " +
            "AND s.id <> (SELECT MAX(x.id) FROM scans x WHERE x.repo_id=s.repo_id AND x.pr_id=s.pr_id)";
        (string, object?)[] a = [("$c", cut)];
        await Sql.ExecAsync(c, $"DELETE FROM scan_findings WHERE scan_id IN ({victims})", a, tx, ct);
        await Sql.ExecAsync(c, $"DELETE FROM skipped_files WHERE scan_id IN ({victims})", a, tx, ct);
        await Sql.ExecAsync(c, $"DELETE FROM scan_files WHERE scan_id IN ({victims})", a, tx, ct);
        await Sql.ExecAsync(c, $"DELETE FROM summary_items WHERE scan_id IN ({victims})", a, tx, ct);
        var n = await Sql.ExecAsync(c, $"DELETE FROM scans WHERE id IN ({victims})", a, tx, ct);
        await Sql.ExecAsync(c, "DELETE FROM findings WHERE id NOT IN (SELECT finding_id FROM scan_findings)", tx: tx, ct: ct);
        await Sql.ExecAsync(c, "DELETE FROM pr_state WHERE NOT EXISTS (SELECT 1 FROM scans s WHERE s.repo_id=pr_state.repo_id AND s.pr_id=pr_state.pr_id)", tx: tx, ct: ct);
        await tx.CommitAsync(ct);
        return n;
    }
}
