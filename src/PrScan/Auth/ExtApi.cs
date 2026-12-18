using Microsoft.AspNetCore.RateLimiting;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Mcp;
using PrScan.Options;

namespace PrScan.Auth;

/// <summary>
/// JSON API for the Azure DevOps extension (docs/DESIGN.md, "Azure DevOps extension"). Authenticated only by the "AdoUser" scheme
/// (the signed-in person's own Azure DevOps token); access to a PR or repository is whatever Azure DevOps grants that token.
/// </summary>
public static class ExtApi
{
    public const string Path = "/api/ext", CorsPolicy = "ext", RateLimitPolicy = "ext";
    public const int MaxFindings = 100, MaxScans = 50, RequestsPerMinute = 120;

    public static void AddPolicies(Microsoft.AspNetCore.Authorization.AuthorizationOptions o) =>
        o.AddPolicy(AdoUserHandler.PolicyName, p => p.AddAuthenticationSchemes(AdoUserHandler.SchemeName).RequireAuthenticatedUser());

    public static void AddRateLimit(RateLimiterOptions o) =>
        o.AddPolicy(RateLimitPolicy, ctx =>
        {
            var token = AdoUserHandler.TokenFrom(ctx.Request);
            var key = string.IsNullOrEmpty(token) ? "ip:" + ctx.Connection.RemoteIpAddress
                : "t:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
            return RateLimitPartition.GetFixedWindowLimiter(key, _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = RequestsPerMinute, Window = TimeSpan.FromMinutes(1), QueueLimit = 0,
            });
        });

    public static void Map(WebApplication app)
    {
        var g = app.MapGroup(Path).RequireAuthorization(AdoUserHandler.PolicyName).RequireCors(CorsPolicy).RequireRateLimiting(RateLimitPolicy);
        g.MapGet("/pr", PullRequestAsync);
        g.MapGet("/repo", RepositoryAsync);
        g.MapPost("/pr/rescan", RescanAsync);
    }

    /// <summary>
    /// Queues a scan of the pull request's current commit for anyone who can read the pull request in Azure DevOps
    /// (user decision 2026-12-18): no PrScan role is needed here, unlike the report page and MCP. The audit entry names the
    /// Azure DevOps account. Nothing is queued while a scan is already queued or running.
    /// </summary>
    private static async Task<IResult> RescanAsync(HttpContext http, string? repositoryId, int? pullRequestId, AdoUserVerifier verifier,
        RepoStore repos, Scanning.PrIntake intake, IOptions<PrScanOptions> options, ILoggerFactory logs)
    {
        if (RepoId(repositoryId) is not { } repoId) return Bad("repositoryId must be a repository GUID.");
        if (pullRequestId is not > 0) return Bad("pullRequestId must be a positive number.");
        var ct = http.RequestAborted;
        switch (await verifier.CanReadPullRequestAsync(AdoUserHandler.TokenFrom(http.Request)!, repoId, pullRequestId.Value, ct))
        {
            case AdoAccess.Denied: return NotFound();
            case AdoAccess.Unavailable: return Unavailable();
        }
        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled)
            return Results.Json(new { error = "This repository is not enabled in PrScan." }, statusCode: StatusCodes.Status409Conflict);

        var u = http.User;
        var who = u.FindFirst("ado-unique-name")?.Value is { Length: > 0 } un ? un : u.FindFirst("name")?.Value ?? "unknown";
        var actor = $"{who} (ado:{u.FindFirst("ado-id")?.Value}, extension)";
        ScanRow? made;
        try { made = await intake.RescanAsync(repo.Id, pullRequestId.Value, actor, ct); }
        catch (Exception e) when (e is Ado.AdoException or HttpRequestException) { return Unavailable(); }
        if (made is null)
            return Results.Json(new { error = "No scan was queued: a scan is already queued or running for this commit, or the pull request is not active." },
                statusCode: StatusCodes.Status409Conflict);
        logs.CreateLogger("ExtApi").LogInformation("extension re-scan queued as scan {ScanId}", made.Id);
        return Results.Json(new { queued = true, scanId = made.Id, status = made.Status, reportUrl = PrFindings.ReportUrl(options.Value, made.Id) },
            statusCode: StatusCodes.Status202Accepted);
    }

    private static string? RepoId(string? s) =>
        Guid.TryParse(s, out var g) && PathRules.IsSafeRepoId(s!) ? g.ToString("D") : null;

    private static IResult Bad(string msg) => Results.Json(new { error = msg }, statusCode: StatusCodes.Status400BadRequest);
    private static IResult NotFound() => Results.Json(new { error = "Not found." }, statusCode: StatusCodes.Status404NotFound);
    private static IResult Unavailable() => Results.Json(new { error = "Azure DevOps could not be reached." }, statusCode: StatusCodes.Status502BadGateway);

    private static async Task<IResult> PullRequestAsync(HttpContext http, string? repositoryId, int? pullRequestId, AdoUserVerifier verifier,
        RepoStore repos, ScanStore scans, FindingStore findings, IOptions<PrScanOptions> options, ILoggerFactory logs)
    {
        if (RepoId(repositoryId) is not { } repoId) return Bad("repositoryId must be a repository GUID.");
        if (pullRequestId is not > 0) return Bad("pullRequestId must be a positive number.");
        var ct = http.RequestAborted;
        switch (await verifier.CanReadPullRequestAsync(AdoUserHandler.TokenFrom(http.Request)!, repoId, pullRequestId.Value, ct))
        {
            case AdoAccess.Denied: return NotFound(); // the same answer whether it exists or not
            case AdoAccess.Unavailable: return Unavailable();
        }

        var o = options.Value;
        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled)
            return Results.Json(Shape(false, null, [], 0, 0, o));

        var loaded = await PrFindings.LoadAsync(scans, findings, repo.Id, pullRequestId.Value, ct);
        logs.CreateLogger("ExtApi").LogInformation("extension read of a pull request: {Open} open, {ReportOnly} report-only findings", loaded.Open.Count, loaded.ReportOnlyCount);
        return Results.Json(Shape(true, loaded.Scan, loaded.Open, loaded.Open.Count, loaded.ReportOnlyCount, o));
    }

    private static object Shape(bool enabled, ScanRow? scan, List<Pages.Scans.FindingView> open, int openCount, int reportOnly, PrScanOptions o) => new
    {
        enabled,
        scan = scan is null ? null : new
        {
            id = scan.Id, status = scan.Status, result = PrFindings.Result(scan), commit = scan.SourceCommit,
            finishedAt = Utc(scan.FinishedAt), reportUrl = PrFindings.ReportUrl(o, scan.Id),
        },
        openCount,
        bySeverity = new
        {
            critical = open.Count(v => v.F.Severity == "critical"), high = open.Count(v => v.F.Severity == "high"),
            medium = open.Count(v => v.F.Severity == "medium"), low = open.Count(v => v.F.Severity == "low"),
        },
        findings = open.Take(MaxFindings).Select(v => new
        {
            id = v.F.Id, severity = v.F.Severity, category = v.F.Category, source = v.F.IsBuiltIn ? "built-in" : "ai",
            file = v.F.File, line = v.F.Line, title = PrFindings.Cap(v.F.Title), explanation = PrFindings.Cap(v.F.Body),
            suggestion = PrFindings.Cap(v.F.Suggestion),
        }).ToList(),
        reportOnlyCount = reportOnly,
    };

    private static async Task<IResult> RepositoryAsync(HttpContext http, string? repositoryId, AdoUserVerifier verifier, RepoStore repos, ScanStore scans,
        IOptions<PrScanOptions> options, ILoggerFactory logs)
    {
        if (RepoId(repositoryId) is not { } repoId) return Bad("repositoryId must be a repository GUID.");
        var ct = http.RequestAborted;
        switch (await verifier.CanReadRepositoryAsync(AdoUserHandler.TokenFrom(http.Request)!, repoId, ct))
        {
            case AdoAccess.Denied: return NotFound();
            case AdoAccess.Unavailable: return Unavailable();
        }

        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled) return Results.Json(new { enabled = false, scans = Array.Empty<object>() });
        var (items, _) = await scans.ListAsync(repo.Id, null, null, null, MaxScans, 0, ct);
        var o = options.Value;
        logs.CreateLogger("ExtApi").LogInformation("extension read of a repository: {Count} scans", items.Count);
        return Results.Json(new
        {
            enabled = true,
            scans = items.Select(s => new
            {
                id = s.Id, pullRequestId = s.PrId, title = PrFindings.Cap(s.Title, 500), status = s.Status, result = PrFindings.Result(s),
                finishedAt = Utc(s.FinishedAt), reportUrl = PrFindings.ReportUrl(o, s.Id),
            }).ToList(),
        });
    }

    private static DateTimeOffset? Utc(DateTime? d) =>
        d is null ? null : new DateTimeOffset(d.Value.Kind == DateTimeKind.Local ? d.Value.ToUniversalTime() : DateTime.SpecifyKind(d.Value, DateTimeKind.Utc));
}
