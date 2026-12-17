using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PrScan.Options;

namespace PrScan.Dependencies;

/// <summary>State of one ecosystem's local copy. Age and staleness are measured with the injected clock.</summary>
public sealed record EcosystemStatus(
    string Ecosystem, bool Present, DateTimeOffset? ImportedAt, TimeSpan? Age, bool Stale, int AdvisoryCount, string? Source,
    DateTimeOffset? LastAttempt, string? LastError);

public sealed record AdvisoryLookup(bool Available, IReadOnlyDictionary<string, IReadOnlyList<AdvisoryRecord>> ByNameKey);

public interface IAdvisorySource
{
    /// <summary>Advisories for the given package names. Keys of the result are <see cref="Ecosystems.NameKey"/> values. Available is false when no database exists for the ecosystem.</summary>
    Task<AdvisoryLookup> FindAsync(string ecosystem, IReadOnlyCollection<string> names, CancellationToken ct);
    EcosystemStatus GetStatus(string ecosystem);
}

public enum OsvUpdateOutcome { Updated, SkippedFresh, Failed, AlreadyRunning }

public sealed record OsvUpdateResult(string Ecosystem, OsvUpdateOutcome Outcome, string? Message, ImportStats? Stats);

/// <summary>
/// One SQLite file per ecosystem under one folder, separate from the application database. An update builds the new file
/// next to the old one, validates it and swaps it in; any failure leaves the old file untouched. Connections are never
/// pooled, so the swap also works on Windows.
/// </summary>
public sealed class OsvDatabase : IAdvisorySource, IDisposable
{
    private readonly string _dir;
    private readonly OsvOptions _options;
    private readonly IOsvArchiveSource _source;
    private readonly TimeProvider _time;
    private readonly ILogger<OsvDatabase> _log;
    private readonly SemaphoreSlim _updating = new(1, 1);
    private readonly ReaderWriterLockSlim _swap = new();
    private readonly ConcurrentDictionary<string, (DateTimeOffset At, string? Error)> _attempts = new();

    public OsvDatabase(string directory, OsvOptions options, IOsvArchiveSource source, TimeProvider time, ILogger<OsvDatabase> log)
    {
        _dir = directory;
        _options = options;
        _source = source;
        _time = time;
        _log = log;
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        _swap.Dispose();
        _updating.Dispose();
    }

    public string PathFor(string ecosystem) => Path.Combine(_dir, "osv-" + (Ecosystems.Canonical(ecosystem) ?? throw new ArgumentException("unknown ecosystem", nameof(ecosystem))).ToLowerInvariant() + ".db");

    private static string Cs(string path, SqliteOpenMode mode) => new SqliteConnectionStringBuilder { DataSource = path, Mode = mode, Pooling = false }.ToString();

    // ---- status ----
    public IReadOnlyList<EcosystemStatus> GetAllStatus() => _options.EffectiveEcosystems.Select(GetStatus).ToList();

    public EcosystemStatus GetStatus(string ecosystem)
    {
        var eco = Ecosystems.Canonical(ecosystem) ?? ecosystem;
        _attempts.TryGetValue(eco, out var attempt);
        DateTimeOffset? at = null;
        var count = 0;
        string? source = null;
        var present = false;
        var path = Ecosystems.Canonical(eco) is null ? null : PathFor(eco);
        if (path is not null && File.Exists(path))
        {
            _swap.EnterReadLock();
            try
            {
                using var db = new SqliteConnection(Cs(path, SqliteOpenMode.ReadOnly));
                db.Open();
                using var c = db.CreateCommand();
                c.CommandText = "SELECT key, value FROM meta";
                using var r = c.ExecuteReader();
                while (r.Read())
                    switch (r.GetString(0))
                    {
                        case "imported_at" when DateTimeOffset.TryParse(r.GetString(1), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var t): at = t; break;
                        case "advisory_count" when int.TryParse(r.GetString(1), NumberStyles.None, CultureInfo.InvariantCulture, out var n): count = n; break;
                        case "source": source = r.GetString(1); break;
                    }
                present = at is not null;
            }
            catch (SqliteException) { present = false; }
            finally { _swap.ExitReadLock(); }
        }
        var age = present ? _time.GetUtcNow() - at!.Value : (TimeSpan?)null;
        var stale = age is { } a && a > TimeSpan.FromDays(_options.StaleAfterDays);
        return new EcosystemStatus(eco, present, present ? at : null, age, stale, count, source,
            attempt.At == default ? null : attempt.At, attempt.Error);
    }

    // ---- lookup ----
    public Task<AdvisoryLookup> FindAsync(string ecosystem, IReadOnlyCollection<string> names, CancellationToken ct)
    {
        var eco = Ecosystems.Canonical(ecosystem);
        var path = eco is null ? null : PathFor(eco);
        var empty = new Dictionary<string, IReadOnlyList<AdvisoryRecord>>();
        if (path is null || !File.Exists(path)) return Task.FromResult(new AdvisoryLookup(false, empty));

        _swap.EnterReadLock();
        try
        {
            using var db = new SqliteConnection(Cs(path, SqliteOpenMode.ReadOnly));
            db.Open();
            using var c = db.CreateCommand();
            c.CommandText = """
                SELECT a.id, a.summary, a.severity, a.severity_known, a.score, a.aliases, a.affected
                FROM affected_name n JOIN advisory a ON a.id = n.advisory_id WHERE n.name_key = $k
                """;
            var p = c.Parameters.Add("$k", SqliteType.Text);
            var result = new Dictionary<string, IReadOnlyList<AdvisoryRecord>>(StringComparer.Ordinal);
            foreach (var name in names)
            {
                ct.ThrowIfCancellationRequested();
                var key = Ecosystems.NameKey(eco!, name);
                if (result.ContainsKey(key)) continue;
                p.Value = key;
                List<AdvisoryRecord>? list = null;
                using var r = c.ExecuteReader();
                while (r.Read())
                {
                    list ??= [];
                    list.Add(new AdvisoryRecord(
                        r.GetString(0), JsonSerializer.Deserialize<List<string>>(r.GetString(5)) ?? [], r.GetString(1),
                        (SeverityLevel)r.GetInt32(2), r.GetInt32(3) == 1, r.IsDBNull(4) ? null : r.GetDouble(4),
                        OsvRecordParser.DeserializeAffected(r.GetString(6))).WithMaliciousSeverity());
                }
                if (list is not null) result[key] = list;
            }
            return Task.FromResult(new AdvisoryLookup(true, result));
        }
        catch (SqliteException)
        {
            return Task.FromResult(new AdvisoryLookup(false, empty)); // unreadable file counts as "database missing", never as "no vulnerabilities"
        }
        finally { _swap.ExitReadLock(); }
    }

    // ---- update ----
    /// <summary>
    /// Imports every configured ecosystem that is older than <paramref name="onlyOlderThan"/> (all of them when null).
    /// Never runs in parallel with itself: a second caller gets AlreadyRunning. One failing ecosystem does not stop the others.
    /// </summary>
    public async Task<IReadOnlyList<OsvUpdateResult>> UpdateAsync(TimeSpan? onlyOlderThan, CancellationToken ct)
    {
        if (!await _updating.WaitAsync(0, ct)) return [new("*", OsvUpdateOutcome.AlreadyRunning, "an update is already running", null)];
        try
        {
            var results = new List<OsvUpdateResult>();
            foreach (var eco in _options.EffectiveEcosystems)
            {
                ct.ThrowIfCancellationRequested();
                if (onlyOlderThan is { } min && GetStatus(eco) is { Present: true, Age: { } age } && age < min)
                {
                    results.Add(new(eco, OsvUpdateOutcome.SkippedFresh, null, null));
                    continue;
                }
                results.Add(await UpdateOneAsync(eco, ct));
            }
            return results;
        }
        finally { _updating.Release(); }
    }

    private async Task<OsvUpdateResult> UpdateOneAsync(string eco, CancellationToken ct)
    {
        var final = PathFor(eco);
        var staging = final + ".new";
        var tempDir = Path.Combine(_dir, "tmp");
        OsvArchive? archive = null;
        var now = _time.GetUtcNow();
        try
        {
            TryDelete(staging);
            archive = await _source.FetchAsync(eco, tempDir, ct);
            var size = new FileInfo(archive.Path).Length;
            if (size > _options.MaxDownloadMegabytes * 1024L * 1024) throw new OsvException("the archive is larger than the allowed size");

            var limits = OsvLimits.From(_options);
            var stats = await Task.Run(() => OsvImporter.Import(archive.Path, eco, staging, limits, now, archive.Source, ct), ct);

            if (stats.Imported == 0) throw new OsvException("the archive holds no usable advisories");
            if (stats.Malformed > 5 + ((stats.Imported + stats.Malformed) / 100)) throw new OsvException($"too many unreadable records ({stats.Malformed})");
            var old = GetStatus(eco);
            if (old.Present && old.AdvisoryCount >= 100 && stats.Imported < old.AdvisoryCount / 2)
                throw new OsvException($"the new archive has {stats.Imported} advisories against {old.AdvisoryCount} before; refusing to replace it");
            OsvImporter.Validate(staging, eco, stats.Imported);

            Swap(staging, final);
            _attempts[eco] = (now, null);
            _log.LogInformation("OSV {Ecosystem} updated: {Imported} advisories, {Withdrawn} withdrawn skipped", eco, stats.Imported, stats.Withdrawn);
            return new(eco, OsvUpdateOutcome.Updated, null, stats);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e)
        {
            // Anything else (a locked file, a full disk, a bad archive) fails this ecosystem only; the others still run.
            var msg = e is OsvException ? e.Message : e is InvalidDataException or IOException or SqliteException or JsonException
                ? "the archive or database could not be read" : "the update failed unexpectedly";
            _attempts[eco] = (now, msg);
            _log.LogWarning("OSV {Ecosystem} update failed, the previous database is kept: {Message}", eco, msg);
            return new(eco, OsvUpdateOutcome.Failed, msg, null);
        }
        finally
        {
            TryDelete(staging);
            if (archive is { Temporary: true }) TryDelete(archive.Path);
        }
    }

    private void Swap(string staging, string final)
    {
        _swap.EnterWriteLock();
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                try { File.Move(staging, final, overwrite: true); return; }
                catch (IOException) when (attempt < 5) { Thread.Sleep(100); }
            }
        }
        finally { _swap.ExitWriteLock(); }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { /* best effort */ } catch (UnauthorizedAccessException) { /* best effort */ }
    }
}
