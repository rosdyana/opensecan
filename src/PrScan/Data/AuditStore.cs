namespace PrScan.Data;

public sealed class AuditStore(Db db, TimeProvider time)
{
    public async Task AddAsync(string actor, string action, string detail = "", CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "INSERT INTO audit (at, actor, action, detail) VALUES ($t,$a,$x,$d)",
            [("$t", Sql.Utc(time.GetUtcNow())), ("$a", actor), ("$x", action), ("$d", detail)], ct: ct);
    }

    public async Task<List<AuditRow>> ListAsync(int limit = 200, int offset = 0, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, "SELECT id, at, actor, action, detail FROM audit ORDER BY id DESC LIMIT $l OFFSET $o",
            r => new AuditRow(r.GetInt64(0), r.Time(1)!.Value, r.GetString(2), r.GetString(3), r.GetString(4)),
            [("$l", limit), ("$o", offset)], ct: ct);
    }
}
