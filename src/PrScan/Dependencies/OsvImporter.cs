using System.Buffers.Binary;
using System.IO.Compression;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace PrScan.Dependencies;

/// <summary>An update step failed. The message is short and safe to show; the previous database is kept.</summary>
public sealed class OsvException(string message) : Exception(message);

public sealed record OsvLimits(long MaxEntryBytes, long MaxTotalBytes, int MaxEntries, int MaxRatio = 200)
{
    public static OsvLimits From(PrScan.Options.OsvOptions o) =>
        new(o.MaxEntryMegabytes * 1024L * 1024, o.MaxUncompressedMegabytes * 1024L * 1024, o.MaxArchiveEntries);
}

public sealed record ImportStats(int Imported, int Withdrawn, int Skipped, int Malformed, int Oversize);

/// <summary>
/// Streams one ecosystem's all.zip into a new SQLite file. Entries are read one at a time through counting caps, never
/// extracted to disk, so memory stays bounded whatever the archive size. Withdrawn advisories are skipped.
/// </summary>
public static class OsvImporter
{
    public const string SchemaVersion = "1";
    private const int MaxSuspiciousEntries = 10;

    public static ImportStats Import(string zipPath, string ecosystem, string dbPath, OsvLimits lim, DateTimeOffset now, string source, CancellationToken ct)
    {
        if (Ecosystems.Canonical(ecosystem) is null) throw new OsvException("unknown ecosystem");
        int entryCount;
        using (var probe = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.RandomAccess))
            entryCount = ReadEntryCount(probe);
        if (entryCount > lim.MaxEntries) throw new OsvException($"the archive lists {entryCount:N0} entries, more than the limit of {lim.MaxEntries:N0}");

        if (File.Exists(dbPath)) File.Delete(dbPath);
        var cs = new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false }.ToString();
        int imported = 0, withdrawn = 0, skipped = 0, malformed = 0, oversize = 0;
        long total = 0;
        var suspicious = 0;

        using (var db = new SqliteConnection(cs))
        {
            db.Open();
            Exec(db, "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;");
            Exec(db, """
                CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
                CREATE TABLE advisory (id TEXT PRIMARY KEY, summary TEXT NOT NULL, severity INTEGER NOT NULL, severity_known INTEGER NOT NULL,
                    score REAL, aliases TEXT NOT NULL, affected TEXT NOT NULL) WITHOUT ROWID;
                CREATE TABLE affected_name (name_key TEXT NOT NULL, advisory_id TEXT NOT NULL, PRIMARY KEY (name_key, advisory_id)) WITHOUT ROWID;
                """);

            using var insA = db.CreateCommand();
            insA.CommandText = "INSERT OR REPLACE INTO advisory (id, summary, severity, severity_known, score, aliases, affected) VALUES ($id, $s, $sev, $k, $score, $al, $af)";
            var pId = insA.Parameters.Add("$id", SqliteType.Text);
            var pS = insA.Parameters.Add("$s", SqliteType.Text);
            var pSev = insA.Parameters.Add("$sev", SqliteType.Integer);
            var pK = insA.Parameters.Add("$k", SqliteType.Integer);
            var pScore = insA.Parameters.Add("$score", SqliteType.Real);
            var pAl = insA.Parameters.Add("$al", SqliteType.Text);
            var pAf = insA.Parameters.Add("$af", SqliteType.Text);
            using var insN = db.CreateCommand();
            insN.CommandText = "INSERT OR IGNORE INTO affected_name (name_key, advisory_id) VALUES ($n, $id)";
            var pN = insN.Parameters.Add("$n", SqliteType.Text);
            var pNId = insN.Parameters.Add("$id", SqliteType.Text);

            var tx = db.BeginTransaction();
            insA.Transaction = tx;
            insN.Transaction = tx;
            var pending = 0;
            var buffer = new MemoryStream();

            using var zip = new ZipArchive(new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, FileOptions.RandomAccess), ZipArchiveMode.Read);
            foreach (var entry in zip.Entries)
            {
                ct.ThrowIfCancellationRequested();
                var name = entry.FullName;
                if (!SafeName(name)) throw new OsvException("the archive contains an unsafe entry name");
                if (name.EndsWith('/')) continue;
                if (!name.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) { skipped++; continue; }

                if (entry.Length > 1024 * 1024 && (entry.CompressedLength == 0 || entry.Length / entry.CompressedLength > lim.MaxRatio))
                {
                    // One odd entry is skipped and counted; a pattern of them is a zip bomb and fails the whole archive.
                    if (++suspicious > MaxSuspiciousEntries) throw new OsvException("the archive looks like a zip bomb (many entries with an extreme compression ratio)");
                    oversize++;
                    continue;
                }
                if (entry.Length > lim.MaxEntryBytes) { oversize++; continue; }

                buffer.SetLength(0);
                using (var es = entry.Open())
                {
                    var chunk = new byte[64 * 1024];
                    int n;
                    var tooBig = false;
                    while ((n = es.Read(chunk, 0, chunk.Length)) > 0)
                    {
                        total += n;
                        if (total > lim.MaxTotalBytes) throw new OsvException("the archive expands beyond the allowed total size");
                        if (buffer.Length + n > lim.MaxEntryBytes) { tooBig = true; break; }
                        buffer.Write(chunk, 0, n);
                    }
                    if (tooBig) { oversize++; continue; }
                }

                var parsed = OsvRecordParser.TryParse(buffer.GetBuffer().AsMemory(0, (int)buffer.Length), ecosystem, out var bad);
                if (bad) { malformed++; continue; }
                if (parsed is null) { skipped++; continue; }
                if (parsed.Withdrawn) { withdrawn++; continue; }

                var r = parsed.Record;
                pId.Value = r.Id;
                pS.Value = r.Summary;
                pSev.Value = (int)r.Severity;
                pK.Value = r.SeverityKnown ? 1 : 0;
                pScore.Value = r.Score is { } sc ? sc : DBNull.Value;
                pAl.Value = JsonSerializer.Serialize(r.Aliases);
                pAf.Value = OsvRecordParser.SerializeAffected(r.Affected);
                insA.ExecuteNonQuery();
                foreach (var key in r.Affected.Select(a => Ecosystems.NameKey(ecosystem, a.Name)).Distinct(StringComparer.Ordinal))
                {
                    pN.Value = key;
                    pNId.Value = r.Id;
                    insN.ExecuteNonQuery();
                }
                imported++;
                if (++pending >= 2000)
                {
                    tx.Commit();
                    tx.Dispose();
                    tx = db.BeginTransaction();
                    insA.Transaction = tx;
                    insN.Transaction = tx;
                    pending = 0;
                }
            }

            using (var m = db.CreateCommand())
            {
                m.Transaction = tx;
                m.CommandText = "INSERT INTO meta (key, value) VALUES ('ecosystem', $e), ('imported_at', $t), ('source', $s), ('advisory_count', $c), ('schema_version', $v)";
                m.Parameters.AddWithValue("$e", ecosystem);
                m.Parameters.AddWithValue("$t", now.UtcDateTime.ToString("O", System.Globalization.CultureInfo.InvariantCulture));
                m.Parameters.AddWithValue("$s", source);
                m.Parameters.AddWithValue("$c", imported.ToString(System.Globalization.CultureInfo.InvariantCulture));
                m.Parameters.AddWithValue("$v", SchemaVersion);
                m.ExecuteNonQuery();
            }
            tx.Commit();
            tx.Dispose();
        }
        return new ImportStats(imported, withdrawn, skipped, malformed, oversize);
    }

    /// <summary>Opens the finished file and runs SQLite's own integrity check.</summary>
    public static void Validate(string dbPath, string ecosystem, int expectedCount)
    {
        var cs = new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString();
        using var db = new SqliteConnection(cs);
        db.Open();
        if (Scalar(db, "PRAGMA integrity_check") != "ok") throw new OsvException("the new database failed the integrity check");
        if (Scalar(db, "SELECT value FROM meta WHERE key='ecosystem'") != ecosystem) throw new OsvException("the new database is for another ecosystem");
        if (Scalar(db, "SELECT COUNT(*) FROM advisory") != expectedCount.ToString(System.Globalization.CultureInfo.InvariantCulture))
            throw new OsvException("the new database does not hold the expected number of advisories");
    }

    private static string? Scalar(SqliteConnection db, string sql)
    {
        using var c = db.CreateCommand();
        c.CommandText = sql;
        return Convert.ToString(c.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
    }

    private static void Exec(SqliteConnection db, string sql)
    {
        using var c = db.CreateCommand();
        c.CommandText = sql;
        c.ExecuteNonQuery();
    }

    internal static bool SafeName(string n)
    {
        if (n.Length is 0 or > 512 || n[0] == '/') return false;
        foreach (var ch in n)
            if (ch < 0x20 || ch == 0x7f || ch == '\\' || ch == ':') return false;
        foreach (var seg in n.Split('/'))
            if (seg is ".." or ".") return false;
        return true;
    }

    /// <summary>Total entry count from the end-of-central-directory record (and its zip64 companion) before the whole directory is loaded.</summary>
    internal static int ReadEntryCount(FileStream fs)
    {
        var len = fs.Length;
        if (len < 22) throw new OsvException("the file is not a zip archive");
        var tailLen = (int)Math.Min(len, 22 + 65535 + 20);
        var tail = new byte[tailLen];
        fs.Seek(len - tailLen, SeekOrigin.Begin);
        fs.ReadExactly(tail);
        for (var i = tailLen - 22; i >= 0; i--)
        {
            if (tail[i] != 0x50 || tail[i + 1] != 0x4b || tail[i + 2] != 5 || tail[i + 3] != 6) continue;
            var commentLen = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(i + 20));
            if (i + 22 + commentLen != tailLen) continue;
            long entries = BinaryPrimitives.ReadUInt16LittleEndian(tail.AsSpan(i + 10));
            if (entries != 0xFFFF) return (int)entries;
            if (i < 20 || BinaryPrimitives.ReadUInt32LittleEndian(tail.AsSpan(i - 20)) != 0x07064b50) return int.MaxValue; // cannot tell: refuse
            var off = BinaryPrimitives.ReadInt64LittleEndian(tail.AsSpan(i - 20 + 8));
            if (off < 0 || off + 56 > len) throw new OsvException("the zip64 directory is invalid");
            var rec = new byte[56];
            fs.Seek(off, SeekOrigin.Begin);
            fs.ReadExactly(rec);
            if (BinaryPrimitives.ReadUInt32LittleEndian(rec) != 0x06064b50) throw new OsvException("the zip64 directory is invalid");
            var total = BinaryPrimitives.ReadInt64LittleEndian(rec.AsSpan(32));
            return total > int.MaxValue ? int.MaxValue : (int)total;
        }
        throw new OsvException("the file is not a zip archive");
    }
}
