using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Data;

/// <summary>Opens SQLite connections (WAL) and runs the versioned migrations. Plain SQL, parameters only.</summary>
public sealed class Db
{
    private readonly string _connectionString;

    public Db(IOptions<PrScanOptions> options)
    {
        Directory.CreateDirectory(options.Value.DataDirectory);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(options.Value.DataDirectory, "prscan.db"),
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true,
            ForeignKeys = false,
        }.ToString();
    }

    public async Task<SqliteConnection> OpenAsync(CancellationToken ct = default)
    {
        var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct);
        await using var cmd = c.CreateCommand();
        cmd.CommandText = "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=10000; PRAGMA synchronous=NORMAL;";
        await cmd.ExecuteNonQueryAsync(ct);
        return c;
    }

    public async Task MigrateAsync(CancellationToken ct = default)
    {
        await using var c = await OpenAsync(ct);
        await Sql.ExecAsync(c, "CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)", ct: ct);
        var applied = (await Sql.QueryAsync(c, "SELECT version FROM schema_version", r => r.GetInt32(0), ct: ct)).ToHashSet();

        var asm = typeof(Db).Assembly;
        var scripts = asm.GetManifestResourceNames()
            .Where(n => n.Contains(".Migrations.") && n.EndsWith(".sql", StringComparison.Ordinal))
            .Select(n => (Name: n, Version: ParseVersion(n)))
            .OrderBy(x => x.Version);

        foreach (var (name, version) in scripts)
        {
            if (applied.Contains(version)) continue;
            using var stream = asm.GetManifestResourceStream(name)!;
            using var reader = new StreamReader(stream);
            var sql = await reader.ReadToEndAsync(ct);
            await using var tx = (SqliteTransaction)await c.BeginTransactionAsync(ct);
            await Sql.ExecAsync(c, sql, tx: tx, ct: ct);
            await Sql.ExecAsync(c, "INSERT INTO schema_version (version, applied_at) VALUES ($v, $t)",
                [("$v", version), ("$t", DateTime.UtcNow.ToString("O"))], tx, ct);
            await tx.CommitAsync(ct);
        }
    }

    private static int ParseVersion(string resource)
    {
        // PrScan.Data.Migrations.001_init.sql
        var file = resource.Split('.')[^2];
        return int.Parse(file.Split('_')[0]);
    }
}

public static class Sql
{
    public static async Task<int> ExecAsync(SqliteConnection c, string sql, (string, object?)[]? args = null,
        SqliteTransaction? tx = null, CancellationToken ct = default)
    {
        await using var cmd = Make(c, sql, args, tx);
        return await cmd.ExecuteNonQueryAsync(ct);
    }

    public static async Task<List<T>> QueryAsync<T>(SqliteConnection c, string sql, Func<SqliteDataReader, T> map,
        (string, object?)[]? args = null, SqliteTransaction? tx = null, CancellationToken ct = default)
    {
        await using var cmd = Make(c, sql, args, tx);
        await using var r = await cmd.ExecuteReaderAsync(ct);
        List<T> list = [];
        while (await r.ReadAsync(ct)) list.Add(map(r));
        return list;
    }

    public static async Task<T?> ScalarAsync<T>(SqliteConnection c, string sql, (string, object?)[]? args = null,
        SqliteTransaction? tx = null, CancellationToken ct = default)
    {
        await using var cmd = Make(c, sql, args, tx);
        var v = await cmd.ExecuteScalarAsync(ct);
        if (v is null or DBNull) return default;
        return (T)Convert.ChangeType(v, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T));
    }

    public static SqliteCommand Make(SqliteConnection c, string sql, (string, object?)[]? args, SqliteTransaction? tx)
    {
        var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        if (args is not null)
            foreach (var (n, v) in args) cmd.Parameters.AddWithValue(n, v ?? DBNull.Value);
        return cmd;
    }

    public static string? Str(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    public static long? NullableInt64(this SqliteDataReader r, int i) => r.IsDBNull(i) ? null : r.GetInt64(i);
    public static DateTime? Time(this SqliteDataReader r, int i) =>
        r.IsDBNull(i) ? null : DateTime.Parse(r.GetString(i), null, System.Globalization.DateTimeStyles.RoundtripKind);

    public static string Utc(DateTimeOffset t) => t.UtcDateTime.ToString("O");
}
