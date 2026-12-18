using Microsoft.Extensions.Caching.Memory;
using PrScan.Auth;

namespace PrScan.Data;

public sealed record UserRow(string Oid, string Name, string Role, DateTime? Created, DateTime? LastSignin, bool Disabled);

public enum UserChange { Ok, NotFound, InvalidRole, LastAdmin }

/// <summary>
/// The users table: who may sign in and with which role. Every read on the request path goes through a cache of a few seconds
/// that is cleared by every write in this process, so a role change applies on the next request.
/// </summary>
public sealed class UserStore(Db db, TimeProvider time, IMemoryCache cache)
{
    public static readonly TimeSpan CacheFor = TimeSpan.FromSeconds(5);
    private const string Cols = "oid, name, role, created, last_signin, disabled";
    private const string NoEnabledAdmin = "NOT EXISTS (SELECT 1 FROM users WHERE role='Admin' AND disabled=0)";

    private sealed record Cached(UserRow? Row);

    private static UserRow Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetString(2), r.Time(3), r.Time(4), r.GetInt32(5) == 1);

    private static string Key(string oid) => "user:" + oid;

    /// <summary>Drops the cached row (writes in this process do it themselves; tests that change the table directly call it).</summary>
    public void Invalidate(string oid) => cache.Remove(Key(oid));

    public async Task<UserRow?> GetAsync(string oid, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM users WHERE oid=$o", Map, [("$o", oid)], ct: ct)).FirstOrDefault();
    }

    public async Task<UserRow?> GetCachedAsync(string oid, CancellationToken ct = default)
    {
        if (cache.TryGetValue(Key(oid), out Cached? hit) && hit is not null) return hit.Row;
        var row = await GetAsync(oid, ct);
        cache.Set(Key(oid), new Cached(row), CacheFor);
        return row;
    }

    public async Task<List<UserRow>> ListAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM users ORDER BY name COLLATE NOCASE, oid", Map, ct: ct);
    }

    public async Task<bool> HasEnabledAdminAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM users WHERE role='Admin' AND disabled=0", ct: ct) > 0;
    }

    /// <summary>
    /// Records a sign-in. A new person is a Viewer. With <paramref name="setupProof"/> and no enabled Admin yet, the person becomes
    /// Admin: one guarded statement, so two people cannot both win. Returns the row and whether this call made the first Admin.
    /// </summary>
    public async Task<(UserRow Row, bool FirstAdmin)> SignInAsync(string oid, string name, bool setupProof, CancellationToken ct = default)
    {
        var now = Sql.Utc(time.GetUtcNow());
        await using var c = await db.OpenAsync(ct);
        (string, object?)[] a = [("$o", oid), ("$n", name), ("$t", now)];
        var exists = await Sql.ExecAsync(c, "UPDATE users SET name=$n, last_signin=$t WHERE oid=$o", a, ct: ct) > 0;
        var first = false;
        if (setupProof)
            first = exists
                ? await Sql.ExecAsync(c, $"UPDATE users SET role='Admin' WHERE oid=$o AND disabled=0 AND {NoEnabledAdmin}", a, ct: ct) > 0
                : await Sql.ExecAsync(c, $"INSERT INTO users (oid, name, role, created, last_signin, disabled) SELECT $o,$n,'Admin',$t,$t,0 WHERE {NoEnabledAdmin}", a, ct: ct) > 0;
        if (!exists && !first)
            await Sql.ExecAsync(c, "INSERT OR IGNORE INTO users (oid, name, role, created, last_signin, disabled) VALUES ($o,$n,'Viewer',$t,$t,0)", a, ct: ct);
        cache.Remove(Key(oid));
        var row = (await Sql.QueryAsync(c, $"SELECT {Cols} FROM users WHERE oid=$o", Map, [("$o", oid)], ct: ct)).First();
        return (row, first);
    }

    /// <summary>Creates or overwrites a row with exactly this role (development sign-in and tests). An empty role means no access.</summary>
    public async Task SeedAsync(string oid, string name, string role, bool disabled = false, CancellationToken ct = default)
    {
        var now = Sql.Utc(time.GetUtcNow());
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c,
            "INSERT INTO users (oid, name, role, created, last_signin, disabled) VALUES ($o,$n,$r,$t,$t,$d) " +
            "ON CONFLICT(oid) DO UPDATE SET name=$n, role=$r, last_signin=$t, disabled=$d",
            [("$o", oid), ("$n", name), ("$r", role), ("$t", now), ("$d", disabled ? 1 : 0)], ct: ct);
        cache.Remove(Key(oid));
    }

    /// <summary>The last enabled Admin cannot be demoted: the guard is part of the UPDATE.</summary>
    public async Task<UserChange> SetRoleAsync(string oid, string role, CancellationToken ct = default)
    {
        if (!Roles.All.Contains(role, StringComparer.Ordinal)) return UserChange.InvalidRole;
        await using var c = await db.OpenAsync(ct);
        var n = await Sql.ExecAsync(c,
            "UPDATE users SET role=$r WHERE oid=$o AND ($r='Admin' OR role<>'Admin' OR disabled=1 " +
            "OR EXISTS (SELECT 1 FROM users WHERE role='Admin' AND disabled=0 AND oid<>$o))",
            [("$o", oid), ("$r", role)], ct: ct);
        cache.Remove(Key(oid));
        return n > 0 ? UserChange.Ok : await ExistsAsync(c, oid, ct) ? UserChange.LastAdmin : UserChange.NotFound;
    }

    /// <summary>The last enabled Admin cannot be disabled.</summary>
    public async Task<UserChange> SetDisabledAsync(string oid, bool disabled, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        var n = await Sql.ExecAsync(c,
            "UPDATE users SET disabled=$d WHERE oid=$o AND ($d=0 OR role<>'Admin' OR disabled=1 " +
            "OR EXISTS (SELECT 1 FROM users WHERE role='Admin' AND disabled=0 AND oid<>$o))",
            [("$o", oid), ("$d", disabled ? 1 : 0)], ct: ct);
        cache.Remove(Key(oid));
        return n > 0 ? UserChange.Ok : await ExistsAsync(c, oid, ct) ? UserChange.LastAdmin : UserChange.NotFound;
    }

    private static async Task<bool> ExistsAsync(Microsoft.Data.Sqlite.SqliteConnection c, string oid, CancellationToken ct) =>
        await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM users WHERE oid=$o", [("$o", oid)], ct: ct) > 0;
}
