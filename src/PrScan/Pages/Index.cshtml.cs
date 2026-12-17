using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Pages;

public sealed record ScanListRow(ScanRow Scan, RepoRow? Repo, IReadOnlyDictionary<string, int> Open, string? PrUrl);

/// <summary>Scan list: filter by repository, status and date, newest first, paged.</summary>
[Authorize(Policy = Roles.ViewPolicy)]
public sealed class IndexModel(ScanStore scans, RepoStore repos, WebQueries queries, IOptions<PrScanOptions> options) : PageModel
{
    public static readonly string[] Statuses =
        [ScanStatus.Queued, ScanStatus.Running, ScanStatus.Succeeded, ScanStatus.Failed, ScanStatus.Error, ScanStatus.Superseded, ScanStatus.Outdated];

    public List<ScanListRow> Rows { get; private set; } = [];
    public List<RepoRow> Repos { get; private set; } = [];
    public string? Repo { get; private set; }
    public string? Status { get; private set; }
    public string From { get; private set; } = "";
    public string To { get; private set; } = "";
    public int PageNo { get; private set; } = 1;
    public int PageSize { get; private set; } = Paging.Sizes[0];
    public int LastPage { get; private set; } = 1;
    public long Total { get; private set; }

    public async Task OnGetAsync(string? repo, string? status, string? from, string? to, int? p, int? size, CancellationToken ct)
    {
        Repos = await repos.ListAsync(ct: ct);
        Repo = Repos.FirstOrDefault(r => r.Id == repo)?.Id;
        Status = Statuses.Contains(status ?? "") ? status : null;
        var f = Date(from);
        var t = Date(to);
        From = f?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "";
        To = t?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? "";
        PageSize = Paging.Size(size);
        PageNo = Paging.Page(p);

        var end = t?.AddDays(1); // the end date is inclusive
        var (items, total) = await scans.ListAsync(Repo, Status, f, end, PageSize, Paging.Offset(PageNo, PageSize), ct);
        LastPage = Paging.LastPage(total, PageSize);
        if (PageNo > LastPage)
        {
            PageNo = LastPage;
            (items, total) = await scans.ListAsync(Repo, Status, f, end, PageSize, Paging.Offset(PageNo, PageSize), ct);
        }
        Total = total;
        var counts = await queries.OpenCountsAsync(items.Select(i => i.Id).ToArray(), ct);
        var byId = Repos.ToDictionary(r => r.Id);
        Rows = items.Select(s =>
        {
            byId.TryGetValue(s.RepoId, out var r);
            return new ScanListRow(s, r, counts.TryGetValue(s.Id, out var c) ? c : new Dictionary<string, int>(), Fmt.PullRequestUrl(options.Value.Ado, r, s.PrId));
        }).ToList();
    }

    /// <summary>Route values for a link to another page that keep the current filters.</summary>
    public Dictionary<string, string?> RouteFor(int page) => new()
    {
        ["repo"] = Repo, ["status"] = Status, ["from"] = From.Length == 0 ? null : From, ["to"] = To.Length == 0 ? null : To,
        ["size"] = PageSize == Paging.Sizes[0] ? null : PageSize.ToString(CultureInfo.InvariantCulture),
        ["p"] = page == 1 ? null : page.ToString(CultureInfo.InvariantCulture),
    };

    private static DateTime? Date(string? s) =>
        DateTime.TryParseExact(s, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var d) ? d : null;
}
