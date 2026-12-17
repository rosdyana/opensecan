namespace PrScan.Data;

public sealed class RepoStore(Db db)
{
    private const string Cols = "id, project, name, enabled, provider, gate, scan_drafts, builtin_only, disabled_scanners, quality_gate, trial";

    private static RepoRow Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.GetInt32(3) == 1, r.Str(4), r.GetString(5), r.GetInt32(6) == 1, r.GetInt32(7) == 1, r.GetString(8), r.GetInt32(9) == 1, r.GetInt32(10) == 1);

    public async Task<RepoRow?> GetAsync(string id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM repos WHERE id=$id", Map, [("$id", id)], ct: ct)).FirstOrDefault();
    }

    public async Task<List<RepoRow>> ListAsync(bool enabledOnly = false, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM repos {(enabledOnly ? "WHERE enabled=1" : "")} ORDER BY project, name", Map, ct: ct);
    }

    /// <summary>Adds a repo from Azure DevOps (disabled) or refreshes its names.</summary>
    public async Task UpsertDiscoveredAsync(string id, string project, string name, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c,
            "INSERT INTO repos (id, project, name) VALUES ($id,$p,$n) ON CONFLICT(id) DO UPDATE SET project=$p, name=$n",
            [("$id", id), ("$p", project), ("$n", name)], ct: ct);
    }

    public async Task<DateTime?> LastGcAsync(string id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, "SELECT last_gc_at FROM repos WHERE id=$id", r => r.Time(0), [("$id", id)], ct: ct)).FirstOrDefault();
    }

    public async Task SetLastGcAsync(string id, DateTimeOffset at, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE repos SET last_gc_at=$t WHERE id=$id", [("$t", Sql.Utc(at)), ("$id", id)], ct: ct);
    }

    public async Task UpdateSettingsAsync(string id, bool enabled, string? provider, string gate, bool scanDrafts, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE repos SET enabled=$e, provider=$pr, gate=$g, scan_drafts=$d WHERE id=$id",
            [("$e", enabled ? 1 : 0), ("$pr", provider), ("$g", gate), ("$d", scanDrafts ? 1 : 0), ("$id", id)], ct: ct);
    }

    /// <summary>Trial mode: everything runs and comments, but the status posted to the PR never fails.</summary>
    public async Task SetTrialAsync(string id, bool trial, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE repos SET trial=$t WHERE id=$id", [("$t", trial ? 1 : 0), ("$id", id)], ct: ct);
    }

    /// <summary>The built-in scanner settings of a repo: "built-in only" mode and the ids of scanners that are switched off.</summary>
    public async Task SetBuiltInAsync(string id, bool builtInOnly, IEnumerable<string> disabledScanners, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE repos SET builtin_only=$b, disabled_scanners=$d WHERE id=$id",
            [("$b", builtInOnly ? 1 : 0), ("$d", string.Join(',', disabledScanners.Order(StringComparer.Ordinal))), ("$id", id)], ct: ct);
    }

    /// <summary>F75: whether findings of the quality category may fail a PR in this repository.</summary>
    public async Task SetQualityGateAsync(string id, bool qualityGate, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE repos SET quality_gate=$q WHERE id=$id", [("$q", qualityGate ? 1 : 0), ("$id", id)], ct: ct);
    }
}
