using System.Globalization;
using Microsoft.Extensions.Options;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Data;

/// <summary>One ISO week (Monday to Sunday, UTC) of a repository.</summary>
public sealed record TrendWeek(
    DateOnly Start, int IsoYear, int IsoWeek, int Passed, int Failed,
    IReadOnlyDictionary<string, int> NewBySeverity, int Fixed, long InputTokens, long OutputTokens, decimal? Cost, bool CostPartial)
{
    public int Scans => Passed + Failed;
    public double? PassRate => Scans == 0 ? null : (double)Passed / Scans;
    public int NewFindings => NewBySeverity.Values.Sum();
    public string Label => $"{IsoYear}-W{IsoWeek:00}";
}

/// <summary>A sum over several weeks; used for the tiles and the all-repos overview.</summary>
public sealed record TrendTotals(int Passed, int Failed, int NewFindings, int Fixed, long InputTokens, long OutputTokens, decimal? Cost, bool CostPartial)
{
    public int Scans => Passed + Failed;
    public double? PassRate => Scans == 0 ? null : (double)Passed / Scans;
    public long Tokens => InputTokens + OutputTokens;

    public static TrendTotals Of(IEnumerable<TrendWeek> weeks)
    {
        var w = weeks.ToList();
        return new(w.Sum(x => x.Passed), w.Sum(x => x.Failed), w.Sum(x => x.NewFindings), w.Sum(x => x.Fixed),
            w.Sum(x => x.InputTokens), w.Sum(x => x.OutputTokens),
            w.Any(x => x.Cost is not null) ? w.Sum(x => x.Cost ?? 0m) : null, w.Any(x => x.CostPartial));
    }
}

public sealed record RepoTrendSummary(RepoRow Repo, TrendTotals Last4, long OpenFindings);

/// <summary>
/// Weekly numbers per repository, grouped in SQL by the Monday of the ISO week of the scan's finish time (UTC). Scans that ended in
/// error, were superseded or outdated do not count for the pass rate, but the tokens they used do count. Old scans and findings go away
/// with the retention clean-up, so the oldest weeks are only complete when RetentionDays covers them.
/// </summary>
public sealed class TrendStore(Db db, TimeProvider time, IOptions<PrScanOptions> options)
{
    public const int Weeks = 12;

    // Monday of the week of an ISO-8601 UTC text ("2026-12-18T10:00:00.0000000Z"); weekday 0 is the next Sunday, minus 6 days is the Monday before it.
    private static string WeekOf(string col) => $"date(substr({col},1,10),'weekday 0','-6 days')";

    public static DateOnly MondayOf(DateTimeOffset t)
    {
        var d = DateOnly.FromDateTime(t.UtcDateTime);
        return d.AddDays(-(((int)d.DayOfWeek + 6) % 7));
    }

    private static string Price(decimal? p) => p?.ToString(CultureInfo.InvariantCulture) ?? "";

    private sealed record ScanAgg(string Repo, string Week, string Status, string Provider, int Count, long In, long Out);

    /// <summary>The last 12 weeks of one repository, oldest first.</summary>
    public async Task<List<TrendWeek>> WeeklyAsync(string repoId, DateTimeOffset? now = null, CancellationToken ct = default)
    {
        var map = await LoadAsync(repoId, Weeks, now ?? time.GetUtcNow(), ct);
        return map.TryGetValue(repoId, out var w) ? w : Empty(Weeks, now ?? time.GetUtcNow());
    }

    /// <summary>The last 4 weeks of every enabled repository, with the findings still open.</summary>
    public async Task<List<RepoTrendSummary>> OverviewAsync(IReadOnlyList<RepoRow> repos, DateTimeOffset? now = null, CancellationToken ct = default)
    {
        var at = now ?? time.GetUtcNow();
        var map = await LoadAsync(null, 4, at, ct);
        await using var c = await db.OpenAsync(ct);
        var open = (await Sql.QueryAsync(c,
            "SELECT repo_id, COUNT(*) FROM findings WHERE state='open' AND waived=0 AND existing=0 GROUP BY repo_id",
            r => (r.GetString(0), r.GetInt64(1)), ct: ct)).ToDictionary(x => x.Item1, x => x.Item2);
        return [.. repos.Select(r => new RepoTrendSummary(r, TrendTotals.Of(map.TryGetValue(r.Id, out var w) ? w : Empty(4, at)), open.GetValueOrDefault(r.Id)))];
    }

    private List<TrendWeek> Empty(int weeks, DateTimeOffset now) => Build(weeks, now, [], [], [], new RepoRow("", "", "", true, null, "high", false));

    private async Task<Dictionary<string, List<TrendWeek>>> LoadAsync(string? repoId, int weeks, DateTimeOffset now, CancellationToken ct)
    {
        var first = MondayOf(now).AddDays(-7 * (weeks - 1));
        var from = new DateTime(first.Year, first.Month, first.Day, 0, 0, 0, DateTimeKind.Utc).ToString("O", CultureInfo.InvariantCulture);
        var repoFilter = repoId is null ? "" : " AND {0}.repo_id=$r";
        (string, object?)[] args = repoId is null ? [("$from", from)] : [("$from", from), ("$r", repoId)];

        await using var c = await db.OpenAsync(ct);
        var scans = await Sql.QueryAsync(c,
            $"SELECT repo_id, {WeekOf("finished_at")}, status, COALESCE(provider,''), COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) " +
            $"FROM scans WHERE finished_at IS NOT NULL AND finished_at>=$from AND status IN ('succeeded','failed','error','superseded','outdated'){string.Format(repoFilter, "scans")} " +
            "GROUP BY repo_id, 2, status, 4",
            r => new ScanAgg(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetInt64(5), r.GetInt64(6)), args, ct: ct);
        // AI answers to "/ask" in finding threads (F41) use tokens outside any scan: added as rows of their own status, so they
        // count for tokens and cost but never for the number of scans or the pass rate.
        scans.AddRange(await Sql.QueryAsync(c,
            $"SELECT repo_id, {WeekOf("answered_at")}, 'ask', COALESCE(provider,''), 0, COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0) " +
            $"FROM ask_replies WHERE answered_at>=$from AND (input_tokens>0 OR output_tokens>0){string.Format(repoFilter, "ask_replies")} " +
            "GROUP BY repo_id, 2, 4",
            r => new ScanAgg(r.GetString(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt32(4), r.GetInt64(5), r.GetInt64(6)), args, ct: ct));

        var wf = WeekOf("COALESCE(s.finished_at, s.queued_at)");
        var created = await Sql.QueryAsync(c,
            $"SELECT f.repo_id, {wf}, f.severity, COUNT(*) FROM findings f JOIN scans s ON s.id=f.first_scan_id " +
            $"WHERE f.existing=0 AND COALESCE(s.finished_at, s.queued_at)>=$from{string.Format(repoFilter, "f")} GROUP BY f.repo_id, 2, f.severity",
            r => (Repo: r.GetString(0), Week: r.GetString(1), Sev: r.GetString(2), N: r.GetInt32(3)), args, ct: ct);
        // The scan that last touched a fixed finding is the one that saw it fixed.
        var fixedRows = await Sql.QueryAsync(c,
            $"SELECT f.repo_id, {wf}, COUNT(*) FROM findings f JOIN scans s ON s.id=f.last_scan_id " +
            $"WHERE f.state='fixed' AND f.existing=0 AND COALESCE(s.finished_at, s.queued_at)>=$from{string.Format(repoFilter, "f")} GROUP BY f.repo_id, 2",
            r => (Repo: r.GetString(0), Week: r.GetString(1), N: r.GetInt32(2)), args, ct: ct);

        var repoRows = await Sql.QueryAsync(c, "SELECT id, provider FROM repos", r => (r.GetString(0), r.Str(1)), ct: ct);
        var result = new Dictionary<string, List<TrendWeek>>();
        foreach (var repo in repoRows.Where(r => repoId is null || r.Item1 == repoId))
        {
            var row = new RepoRow(repo.Item1, "", "", true, repo.Item2, "high", false);
            result[repo.Item1] = Build(weeks, now,
                [.. scans.Where(s => s.Repo == repo.Item1)],
                [.. created.Where(s => s.Repo == repo.Item1).Select(s => (s.Week, s.Sev, s.N))],
                [.. fixedRows.Where(s => s.Repo == repo.Item1).Select(s => (s.Week, s.N))], row);
        }
        return result;
    }

    private List<TrendWeek> Build(int weeks, DateTimeOffset now, List<ScanAgg> scans, List<(string Week, string Sev, int N)> created, List<(string Week, int N)> fixedRows, RepoRow repo)
    {
        var providers = options.Value.Providers;
        var fallback = repo.Provider ?? options.Value.DefaultProvider; // scans from before the provider was stored: the repo's current one
        var first = MondayOf(now).AddDays(-7 * (weeks - 1));
        List<TrendWeek> list = [];
        for (var i = 0; i < weeks; i++)
        {
            var start = first.AddDays(7 * i);
            var key = start.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
            var mine = scans.Where(s => s.Week == key).ToList();
            decimal? cost = null;
            var partial = false;
            foreach (var s in mine.Where(s => s.In + s.Out > 0))
            {
                var name = s.Provider.Length > 0 ? s.Provider : fallback;
                if (providers.TryGetValue(name ?? "", out var p) && (p.InputPricePerMillion is not null || p.OutputPricePerMillion is not null))
                    cost = (cost ?? 0m) + s.In * (p.InputPricePerMillion ?? 0m) / 1_000_000m + s.Out * (p.OutputPricePerMillion ?? 0m) / 1_000_000m;
                else partial = true;
            }
            var sev = Severities.All.ToDictionary(x => x, x => created.Where(n => n.Week == key && n.Sev == x).Sum(n => n.N));
            list.Add(new TrendWeek(start, ISOWeek.GetYear(start.ToDateTime(TimeOnly.MinValue)), ISOWeek.GetWeekOfYear(start.ToDateTime(TimeOnly.MinValue)),
                CountScans(mine, ScanStatus.Succeeded), CountScans(mine, ScanStatus.Failed),
                sev, fixedRows.Where(n => n.Week == key).Sum(n => n.N), mine.Sum(s => s.In), mine.Sum(s => s.Out), cost, partial && cost is not null));
        }
        return list;
    }

    private static int CountScans(List<ScanAgg> rows, string status) => rows.Where(r => r.Status == status).Sum(r => r.Count);
}
