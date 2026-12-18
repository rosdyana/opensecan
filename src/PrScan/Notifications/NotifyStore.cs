using Microsoft.AspNetCore.DataProtection;
using PrScan.Data;

namespace PrScan.Notifications;

public static class NotifyEvents
{
    public const string GateFailed = "gate_failed", ScanError = "scan_error", PassedAfterFailing = "passed_after_failing", Test = "test";
}

public static class NotifyChannels
{
    public const string Email = "email", Teams = "teams";
}

public sealed record RepoNotify(string RepoId, string Emails, bool HasTeams, bool OnGateFailed, bool OnScanError, bool OnPassedAfterFailing)
{
    public List<string> EmailList => [.. Emails.Split('\n', StringSplitOptions.RemoveEmptyEntries)];
    public static RepoNotify Default(string repoId) => new(repoId, "", false, true, true, false);
}

public sealed record NotifyStatusRow(string RepoId, string Project, string Name, string Channel, DateTime At, bool Ok, string Message);

public sealed class NotifyStore(Db db, IDataProtectionProvider dp, TimeProvider time)
{
    public const string Purpose = "PrScan.Notifications.Teams.v1";
    private IDataProtector Protector => dp.CreateProtector(Purpose);

    private const string Cols = "repo_id, emails, teams_url_protected IS NOT NULL, on_gate_failed, on_scan_error, on_passed_after_failing";

    private static RepoNotify Map(Microsoft.Data.Sqlite.SqliteDataReader r) =>
        new(r.GetString(0), r.GetString(1), r.GetInt32(2) == 1, r.GetInt32(3) == 1, r.GetInt32(4) == 1, r.GetInt32(5) == 1);

    public async Task<RepoNotify> GetAsync(string repoId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return (await Sql.QueryAsync(c, $"SELECT {Cols} FROM repo_notify WHERE repo_id=$r", Map, [("$r", repoId)], ct: ct)).FirstOrDefault() ?? RepoNotify.Default(repoId);
    }

    /// <summary>The webhook URL in clear, for sending only. Null when none is set or the stored value cannot be decrypted.</summary>
    public async Task<string?> GetTeamsUrlAsync(string repoId, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        var p = (await Sql.QueryAsync(c, "SELECT teams_url_protected FROM repo_notify WHERE repo_id=$r", r => r.Str(0), [("$r", repoId)], ct: ct)).FirstOrDefault();
        if (p is null) return null;
        try { return Protector.Unprotect(p); }
        catch (System.Security.Cryptography.CryptographicException) { return null; }
    }

    public enum TeamsChange { Keep, Replace, Clear }

    public async Task SaveAsync(string repoId, IEnumerable<string> emails, bool onGateFailed, bool onScanError, bool onPassed, TeamsChange change, string? newUrl, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        await Sql.ExecAsync(c, "INSERT OR IGNORE INTO repo_notify (repo_id) VALUES ($r)", [("$r", repoId)], ct: ct);
        await Sql.ExecAsync(c, "UPDATE repo_notify SET emails=$e, on_gate_failed=$g, on_scan_error=$s, on_passed_after_failing=$p WHERE repo_id=$r",
            [("$e", string.Join('\n', emails)), ("$g", onGateFailed ? 1 : 0), ("$s", onScanError ? 1 : 0), ("$p", onPassed ? 1 : 0), ("$r", repoId)], ct: ct);
        if (change == TeamsChange.Clear)
            await Sql.ExecAsync(c, "UPDATE repo_notify SET teams_url_protected=NULL WHERE repo_id=$r", [("$r", repoId)], ct: ct);
        else if (change == TeamsChange.Replace)
            await Sql.ExecAsync(c, "UPDATE repo_notify SET teams_url_protected=$u WHERE repo_id=$r", [("$u", Protector.Protect(newUrl!)), ("$r", repoId)], ct: ct);
    }

    /// <summary>Claims the (scan, channel) pair. False when this scan already notified that channel.</summary>
    public async Task<bool> TryClaimAsync(long scanId, string channel, string ev, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.ExecAsync(c, "INSERT OR IGNORE INTO notify_sent (scan_id, channel, event, at) VALUES ($s,$c,$e,$t)",
            [("$s", scanId), ("$c", channel), ("$e", ev), ("$t", Sql.Utc(time.GetUtcNow()))], ct: ct) == 1;
    }

    public async Task RecordAsync(string repoId, long? scanId, string channel, bool ok, string message, CancellationToken ct = default)
    {
        var msg = message.Length > 300 ? message[..300] : message;
        var at = Sql.Utc(time.GetUtcNow());
        await using var c = await db.OpenAsync(ct);
        if (scanId is { } s)
            await Sql.ExecAsync(c, "UPDATE notify_sent SET ok=$o, message=$m WHERE scan_id=$s AND channel=$c", [("$o", ok ? 1 : 0), ("$m", msg), ("$s", s), ("$c", channel)], ct: ct);
        await Sql.ExecAsync(c,
            "INSERT INTO notify_status (repo_id, channel, at, ok, message) VALUES ($r,$c,$t,$o,$m) ON CONFLICT(repo_id, channel) DO UPDATE SET at=$t, ok=$o, message=$m",
            [("$r", repoId), ("$c", channel), ("$t", at), ("$o", ok ? 1 : 0), ("$m", msg)], ct: ct);
    }

    public async Task<List<NotifyStatusRow>> ListStatusAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct);
        return await Sql.QueryAsync(c,
            "SELECT s.repo_id, COALESCE(r.project,''), COALESCE(r.name,''), s.channel, s.at, s.ok, s.message FROM notify_status s LEFT JOIN repos r ON r.id=s.repo_id ORDER BY r.project, r.name, s.channel",
            r => new NotifyStatusRow(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.Time(4)!.Value, r.GetInt32(5) == 1, r.GetString(6)), ct: ct);
    }
}
