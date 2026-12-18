using PrScan.Scanning;

namespace PrScan.Data;

public sealed record FalsePositiveRow(long Id, string RepoId, string MatchKey, string RuleId, string Category, string File, string LineText,
    string Reason, string CreatedBy, DateTime CreatedAt, long? SourceFindingId);

/// <summary>
/// The match key of a finding, stable when the line moves because it uses the normalized line text, not the line number.
/// Built-in: "b|" + rule id + "|" + file + "|" + text. AI: "a|" + category + "|" + file + "|" + text.
/// The text is <see cref="Anchoring.NormalizeLine"/> of the stored line text (secrets already replaced); a finding with no line text
/// (not on a changed line, or a dependency finding) uses "title:" + the normalized title instead.
/// Secrets: "s|" + the finding's fingerprint, which is bound to an HMAC of the secret value, so a different value in the same
/// place is reported again.
/// </summary>
public static class FalsePositiveKey
{
    public const int MaxReason = 500, MaxSample = 300;

    public static string For(FindingRow f)
    {
        // A secret's stored line is redacted, so the line text would match any other secret of that rule on a same-shaped line
        // (a rotated real token included). Its fingerprint carries an HMAC of the value itself, so only that exact value matches.
        if (f.IsBuiltIn && f.Source == "secrets") return $"s|{f.Fingerprint}";
        var text = Anchoring.NormalizeLine(f.LineText);
        if (text.Length == 0) text = "title:" + Anchoring.NormalizeLine(f.Title);
        return f.IsBuiltIn ? $"b|{f.RuleId}|{f.File}|{text}" : $"a|{f.Category}|{f.File}|{text}";
    }

    /// <summary>
    /// Waives new open findings that match a stored key, before anything is published. A row that an earlier scan waived by a
    /// remembered key (so it has no thread) is un-waived once its key is gone, so removing an entry makes later scans report it
    /// again. A row marked by hand keeps its waiver: its thread is by design, which a person decided on that thread.
    /// </summary>
    public static List<FindingRow> Apply(List<FindingRow> rows, IReadOnlyDictionary<string, string> keys) =>
        [.. rows.Select(r =>
        {
            if (r.State != FindingState.Open) return r;
            if (r is { Id: 0, Waived: false } && keys.ContainsKey(For(r))) return r with { Waived = true, WaivedBy = WaivedByRemembered };
            if (r is { Waived: true, ThreadId: null } && r.WaivedBy == WaivedByRemembered && !keys.ContainsKey(For(r))) return r with { Waived = false, WaivedBy = null };
            return r;
        })];

    public const string WaivedByRemembered = "false positive (remembered for this repository)";
    public const string WaivedByPrefix = "false positive";
    public static bool IsFalsePositive(FindingRow f) => f.Waived && f.WaivedBy?.StartsWith(WaivedByPrefix, StringComparison.Ordinal) == true;
}

public sealed class FalsePositiveStore(Db db, TimeProvider time)
{
    private const string Cols = "id, repo_id, match_key, rule_id, category, file, line_text, reason, created_by, created_at, source_finding_id";

    private static FalsePositiveRow Map(Microsoft.Data.Sqlite.SqliteDataReader r) => new(
        r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5), r.GetString(6), r.GetString(7),
        r.GetString(8), r.Time(9)!.Value, r.NullableInt64(10));

    /// <summary>Stores the finding's key; false when the repository already has it (the first reason stays).</summary>
    public async Task<bool> AddAsync(FindingRow f, string reason, string by, CancellationToken ct = default)
    {
        var sample = f.LineText.Length > FalsePositiveKey.MaxSample ? f.LineText[..FalsePositiveKey.MaxSample] : f.LineText;
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c,
            "INSERT OR IGNORE INTO false_positives (repo_id, match_key, rule_id, category, file, line_text, reason, created_by, created_at, source_finding_id) " +
            "VALUES ($r,$k,$ri,$c,$f,$l,$re,$b,$t,$s)",
            [("$r", f.RepoId), ("$k", FalsePositiveKey.For(f)), ("$ri", f.RuleId), ("$c", f.Category), ("$f", f.File), ("$l", sample),
             ("$re", reason), ("$b", by), ("$t", Sql.Utc(time.GetUtcNow())), ("$s", f.Id == 0 ? null : f.Id)], ct: ct) > 0;
    }

    /// <summary>Key to reason, for one repository.</summary>
    public async Task<Dictionary<string, string>> KeysAsync(string repoId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        var rows = await Sql.QueryAsync(c, "SELECT match_key, reason FROM false_positives WHERE repo_id=$r", r => (r.GetString(0), r.GetString(1)), [("$r", repoId)], ct: ct);
        return rows.ToDictionary(x => x.Item1, x => x.Item2, StringComparer.Ordinal);
    }

    public async Task<long> CountAsync(string? repoId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM false_positives WHERE ($r IS NULL OR repo_id=$r)", [("$r", repoId)], ct: ct);
    }

    public async Task<List<FalsePositiveRow>> ListAsync(string? repoId, int limit, int offset, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM false_positives WHERE ($r IS NULL OR repo_id=$r) ORDER BY id DESC LIMIT $l OFFSET $o", Map,
            [("$r", repoId), ("$l", limit), ("$o", offset)], ct: ct);
    }

    public async Task<FalsePositiveRow?> GetAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM false_positives WHERE id=$i", Map, [("$i", id)], ct: ct)).FirstOrDefault();
    }

    public async Task<bool> RemoveAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c, "DELETE FROM false_positives WHERE id=$i", [("$i", id)], ct: ct) > 0;
    }
}
