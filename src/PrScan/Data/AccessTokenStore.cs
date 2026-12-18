using System.Security.Cryptography;
using System.Text;

namespace PrScan.Data;

public sealed record AccessToken(long Id, string Hash, string OwnerOid, string OwnerName, string Name, string Roles,
    DateTime Created, DateTime Expires, DateTime? LastUsed, bool Revoked)
{
    public bool IsExpired(DateTimeOffset now) => Expires <= now.UtcDateTime;
    public string State(DateTimeOffset now) => Revoked ? "revoked" : IsExpired(now) ? "expired" : "active";
}

/// <summary>Token strings and their hashes. The token itself is never stored or logged.</summary>
public static class TokenSecrets
{
    public const string Prefix = "prscan_";
    public const int MaxLength = 128;

    public static string NewToken() =>
        Prefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token))).ToLowerInvariant();
}

public sealed class AccessTokenStore(Db db, TimeProvider time)
{
    public static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);
    private const string Cols = "id, hash, owner_oid, owner_name, name, roles, created, expires, last_used, revoked";

    private static AccessToken Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4), r.GetString(5),
            r.Time(6)!.Value, r.Time(7)!.Value, r.Time(8), r.GetInt32(9) == 1);

    /// <summary>Stores the hash of a new token and returns the row id.</summary>
    public async Task<long> CreateAsync(string hash, string ownerOid, string ownerName, string name, IEnumerable<string> roles, TimeSpan lifetime, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        await using var c = await db.OpenAsync(ct);
        return await Sql.ScalarAsync<long>(c,
            "INSERT INTO access_tokens (hash, owner_oid, owner_name, name, roles, created, expires) VALUES ($h,$o,$n,$m,$r,$c,$e); SELECT last_insert_rowid();",
            [("$h", hash), ("$o", ownerOid), ("$n", ownerName), ("$m", name), ("$r", string.Join(',', roles)), ("$c", Sql.Utc(now)), ("$e", Sql.Utc(now + lifetime))], ct: ct);
    }

    public async Task<AccessToken?> FindByHashAsync(string hash, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM access_tokens WHERE hash=$h", Map, [("$h", hash)], ct: ct)).FirstOrDefault();
    }

    public async Task<List<AccessToken>> ListByOwnerAsync(string ownerOid, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM access_tokens WHERE owner_oid=$o ORDER BY id DESC", Map, [("$o", ownerOid)], ct: ct);
    }

    public async Task<List<AccessToken>> ListAllAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c, $"SELECT {Cols} FROM access_tokens ORDER BY id DESC LIMIT 1000", Map, ct: ct);
    }

    public async Task<AccessToken?> GetAsync(long id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM access_tokens WHERE id=$i", Map, [("$i", id)], ct: ct)).FirstOrDefault();
    }

    /// <summary>Revokes a token; with an owner it only revokes that owner's token. False when nothing matched.</summary>
    public async Task<bool> RevokeAsync(long id, string? onlyOwnerOid = null, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c, "UPDATE access_tokens SET revoked=1 WHERE id=$i AND ($o IS NULL OR owner_oid=$o)",
            [("$i", id), ("$o", onlyOwnerOid)], ct: ct) > 0;
    }

    /// <summary>Sets last_used, at most once per <see cref="TouchInterval"/> per token.</summary>
    public async Task TouchAsync(long id, CancellationToken ct = default)
    {
        var now = time.GetUtcNow();
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "UPDATE access_tokens SET last_used=$t WHERE id=$i AND (last_used IS NULL OR last_used < $cut)",
            [("$t", Sql.Utc(now)), ("$i", id), ("$cut", Sql.Utc(now - TouchInterval))], ct: ct);
    }
}
