namespace PrScan.Data;

/// <summary>Read-only queries only the web pages need. Kept apart so the scan stores stay untouched.</summary>
public sealed class WebQueries(Db db)
{
    /// <summary>Open findings (not waived, not fixed, not report-only existing problems) per scan and severity.</summary>
    public async Task<Dictionary<long, Dictionary<string, int>>> OpenCountsAsync(IReadOnlyCollection<long> scanIds, CancellationToken ct = default)
    {
        Dictionary<long, Dictionary<string, int>> result = [];
        if (scanIds.Count == 0) return result;
        await using var c = await db.OpenAsync(ct);
        var names = scanIds.Select((_, i) => "$s" + i).ToArray();
        var rows = await Sql.QueryAsync(c,
            "SELECT sf.scan_id, f.severity, COUNT(*) FROM scan_findings sf JOIN findings f ON f.id=sf.finding_id " +
            $"WHERE sf.scan_id IN ({string.Join(",", names)}) AND sf.state='open' AND f.waived=0 AND f.existing=0 GROUP BY sf.scan_id, f.severity",
            r => (r.GetInt64(0), r.GetString(1), r.GetInt32(2)),
            [.. scanIds.Select((id, i) => ($"$s{i}", (object?)id))], ct: ct);
        foreach (var (id, sev, n) in rows)
        {
            if (!result.TryGetValue(id, out var d)) result[id] = d = [];
            d[sev] = n;
        }
        return result;
    }

    public async Task<long> AuditCountAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM audit", ct: ct);
    }
}
