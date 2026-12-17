using Microsoft.Data.Sqlite;

namespace PrScan.Data;

public sealed class FindingStore(Db db)
{
    private const string Cols = "id, repo_id, pr_id, fingerprint, severity, category, file, line, line_text, title, body, suggestion, " +
        "anchored, state, first_scan_id, last_scan_id, thread_id, comment_id, thread_status, waived, waived_by, reactivated, rendered_hash, last_seen_commit, fixed_commit, reopen_commit, reason, reopen_kind, last_reply_key, source, rule_id, existing";

    internal static FindingRow Map(SqliteDataReader r) => new(
        r.GetInt64(0), r.GetString(1), r.GetInt32(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6),
        r.GetInt32(7), r.GetString(8), r.GetString(9), r.GetString(10), r.Str(11), r.GetInt32(12) == 1, r.GetString(13),
        r.GetInt64(14), r.GetInt64(15), r.NullableInt64(16), r.NullableInt64(17), r.Str(18), r.GetInt32(19) == 1, r.Str(20),
        r.GetInt32(21) == 1, r.Str(22), r.GetString(23), r.Str(24), r.Str(25), r.Str(26), r.Str(27), r.Str(28), r.GetString(29), r.GetString(30), r.GetInt32(31) == 1);

    public async Task<List<FindingRow>> ListForPrAsync(string repoId, int prId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM findings WHERE repo_id=$r AND pr_id=$p ORDER BY id", Map,
            [("$r", repoId), ("$p", prId)], ct: ct);
    }

    public async Task<List<(FindingRow Finding, string StateInScan)>> ListForScanAsync(long scanId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c,
            $"SELECT {string.Join(", ", Cols.Split(", ").Select(x => "f." + x))}, sf.state FROM findings f JOIN scan_findings sf ON sf.finding_id=f.id WHERE sf.scan_id=$s ORDER BY f.id",
            r => (Map(r), r.GetString(32)), [("$s", scanId)], ct: ct);
    }

    public async Task<FindingRow?> GetAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM findings WHERE id=$i", Map, [("$i", id)], ct: ct)).FirstOrDefault();
    }

    /// <summary>Inserts when Id is 0, otherwise updates every column. Returns the row id.</summary>
    internal static async Task<long> SaveAsync(SqliteConnection c, SqliteTransaction? tx, FindingRow f, CancellationToken ct)
    {
        (string, object?)[] a =
        [
            ("$repo", f.RepoId), ("$pr", f.PrId), ("$fp", f.Fingerprint), ("$sev", f.Severity), ("$cat", f.Category),
            ("$file", f.File), ("$line", f.Line), ("$lt", f.LineText), ("$title", f.Title), ("$body", f.Body),
            ("$sug", f.Suggestion), ("$anc", f.Anchored ? 1 : 0), ("$state", f.State), ("$first", f.FirstScanId),
            ("$last", f.LastScanId), ("$tid", f.ThreadId), ("$cid", f.CommentId), ("$ts", f.ThreadStatus),
            ("$w", f.Waived ? 1 : 0), ("$wb", f.WaivedBy), ("$re", f.Reactivated ? 1 : 0), ("$rh", f.RenderedHash), ("$lsc", f.LastSeenCommit), ("$fc", f.FixedCommit), ("$oc", f.ReopenCommit), ("$rs", f.Reason), ("$rk", f.ReopenKind), ("$lr", f.LastReplyKey),
            ("$src", f.Source), ("$rid", f.RuleId), ("$ex", f.Existing ? 1 : 0),
        ];
        if (f.Id == 0)
        {
            return (await Sql.ScalarAsync<long>(c,
                "INSERT INTO findings (repo_id, pr_id, fingerprint, severity, category, file, line, line_text, title, body, suggestion, anchored, state, " +
                "first_scan_id, last_scan_id, thread_id, comment_id, thread_status, waived, waived_by, reactivated, rendered_hash, last_seen_commit, fixed_commit, reopen_commit, reason, reopen_kind, last_reply_key, source, rule_id, existing) VALUES " +
                "($repo,$pr,$fp,$sev,$cat,$file,$line,$lt,$title,$body,$sug,$anc,$state,$first,$last,$tid,$cid,$ts,$w,$wb,$re,$rh,$lsc,$fc,$oc,$rs,$rk,$lr,$src,$rid,$ex); SELECT last_insert_rowid();",
                a, tx, ct))!;
        }
        await Sql.ExecAsync(c,
            "UPDATE findings SET severity=$sev, category=$cat, file=$file, line=$line, line_text=$lt, title=$title, body=$body, suggestion=$sug, " +
            "anchored=$anc, state=$state, last_scan_id=$last, thread_id=$tid, comment_id=$cid, thread_status=$ts, waived=$w, waived_by=$wb, " +
            "reactivated=$re, rendered_hash=$rh, last_seen_commit=$lsc, fixed_commit=$fc, reopen_commit=$oc, reason=$rs, reopen_kind=$rk, last_reply_key=$lr, fingerprint=$fp, source=$src, rule_id=$rid, existing=$ex WHERE id=$id",
            [.. a, ("$id", f.Id)], tx, ct);
        return f.Id;
    }

    /// <summary>Saved right after Azure DevOps returns the ids, so a crash cannot lose them.</summary>
    public async Task SetThreadAsync(long id, long threadId, long commentId, string renderedHash, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE findings SET thread_id=$t, comment_id=$c, rendered_hash=$h WHERE id=$i",
            [("$t", threadId), ("$c", commentId), ("$h", renderedHash), ("$i", id)], ct: ct);
    }

    /// <summary>Remembers the last reply posted for a finding, so a deleted reply (whose marker is gone) is not posted again.</summary>
    public async Task SetReplyKeyAsync(long id, string key, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE findings SET last_reply_key=$k WHERE id=$i", [("$k", key), ("$i", id)], ct: ct);
    }

    public async Task UpdateThreadStateAsync(FindingRow f, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await SaveAsync(c, null, f, ct);
    }
}
