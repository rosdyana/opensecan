namespace PrScan.Data;

/// <summary>The comments PrScan has handled in finding threads (F41), so a comment is never answered twice.</summary>
public sealed class AskStore(Db db)
{
    public async Task<bool> HandledAsync(string repoId, int prId, int threadId, int commentId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM ask_replies WHERE repo_id=$r AND pr_id=$p AND thread_id=$t AND comment_id=$c",
            [("$r", repoId), ("$p", prId), ("$t", threadId), ("$c", commentId)], ct: ct) > 0;
    }

    /// <summary>False when the comment was already recorded (the unique key decides, so two callers cannot both win).</summary>
    public async Task<bool> TryAddAsync(string repoId, int prId, int threadId, int commentId, string kind, string askedBy, DateTimeOffset at,
        string? provider = null, string? model = null, long inputTokens = 0, long outputTokens = 0, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c, """
            INSERT OR IGNORE INTO ask_replies (repo_id, pr_id, thread_id, comment_id, kind, asked_by, provider, model, answered_at, input_tokens, output_tokens)
            VALUES ($r,$p,$t,$c,$k,$a,$pr,$m,$at,$i,$o)
            """,
            [("$r", repoId), ("$p", prId), ("$t", threadId), ("$c", commentId), ("$k", kind), ("$a", askedBy), ("$pr", provider), ("$m", model),
             ("$at", Sql.Utc(at)), ("$i", inputTokens), ("$o", outputTokens)], ct: ct) > 0;
    }

    public async Task<int> AnswersInThreadAsync(string repoId, int prId, int threadId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (int)await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM ask_replies WHERE repo_id=$r AND pr_id=$p AND thread_id=$t AND kind='answer'",
            [("$r", repoId), ("$p", prId), ("$t", threadId)], ct: ct);
    }

    public async Task<int> AnswersInRepoSinceAsync(string repoId, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (int)await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM ask_replies WHERE repo_id=$r AND kind='answer' AND answered_at>=$s",
            [("$r", repoId), ("$s", Sql.Utc(since))], ct: ct);
    }

    public async Task<bool> LimitNoticeSinceAsync(string repoId, int prId, int threadId, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM ask_replies WHERE repo_id=$r AND pr_id=$p AND thread_id=$t AND kind='limit' AND answered_at>=$s",
            [("$r", repoId), ("$p", prId), ("$t", threadId), ("$s", Sql.Utc(since))], ct: ct) > 0;
    }

    /// <summary>Tokens spent on answers since a time, for the repo; trends can read this later.</summary>
    public async Task<(long Input, long Output)> UsageSinceAsync(string repoId, DateTimeOffset since, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        var r = await Sql.QueryAsync(c, "SELECT COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) FROM ask_replies WHERE repo_id=$r AND answered_at>=$s",
            x => (x.GetInt64(0), x.GetInt64(1)), [("$r", repoId), ("$s", Sql.Utc(since))], ct: ct);
        return r[0];
    }
}
