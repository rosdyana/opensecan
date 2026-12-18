using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Options;
using PrScan.Git;
using PrScan.Options;

namespace PrScan.Scanning;

public static class HookEndpoint
{
    public const string Path = "/hooks/azure-devops";
    public const string RateLimitPolicy = "hook";
    public const string CommentEvent = "ms.vss-code.git-pullrequest-comment-event";
    private const int MaxBody = 1024 * 1024;

    public static void Map(IEndpointRouteBuilder app) =>
        app.MapPost(Path, HandleAsync).AllowAnonymous().RequireRateLimiting(RateLimitPolicy);

    private static async Task<IResult> HandleAsync(HttpContext ctx, IOptions<PrScanOptions> options, PrIntake intake, AskQueue ask, ILoggerFactory lf)
    {
        if (!Authorized(ctx.Request.Headers.Authorization.ToString(), options.Value.Ado))
        {
            lf.CreateLogger("Hook").LogWarning("hook request without valid credentials: user {User}, path {Path}, remote {Remote}",
                "anonymous", ctx.Request.Path.Value, ctx.Connection.RemoteIpAddress);
            ctx.Response.Headers.WWWAuthenticate = "Basic realm=\"prscan\"";
            return Results.StatusCode(StatusCodes.Status401Unauthorized);
        }

        if (ctx.Features.Get<IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } f) f.MaxRequestBodySize = MaxBody;
        if (ctx.Request.ContentLength > MaxBody) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

        JsonDocument doc;
        try
        {
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            int n;
            while ((n = await ctx.Request.Body.ReadAsync(buf)) > 0)
            {
                if (ms.Length + n > MaxBody) return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
                ms.Write(buf, 0, n);
            }
            doc = JsonDocument.Parse(ms.ToArray());
        }
        catch (JsonException) { return Results.BadRequest(); }
        catch (BadHttpRequestException) { return Results.StatusCode(StatusCodes.Status413PayloadTooLarge); }

        using (doc)
        {
            if (doc.RootElement.ValueKind == JsonValueKind.Object && doc.RootElement.TryGetProperty("eventType", out var et)
                && et.ValueKind == JsonValueKind.String && et.GetString() == CommentEvent)
                return HandleComment(doc.RootElement, ask);

            // Only the repository id and PR id are used; everything else in the payload is ignored.
            if (!doc.RootElement.TryGetProperty("resource", out var res) || res.ValueKind != JsonValueKind.Object) return Results.BadRequest();
            string? repoId = res.TryGetProperty("repository", out var r) && r.ValueKind == JsonValueKind.Object
                && r.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : null;
            if (repoId is null || !PathRules.IsSafeRepoId(repoId)
                || !res.TryGetProperty("pullRequestId", out var pe) || !pe.TryGetInt32(out var prId) || prId < 1)
                return Results.BadRequest();

            try
            {
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ctx.RequestAborted);
                cts.CancelAfter(TimeSpan.FromSeconds(20));
                await intake.HandleHintAsync(repoId, prId, "hook", cts.Token);
            }
            catch (Exception e) when (e is not OperationCanceledException || !ctx.RequestAborted.IsCancellationRequested)
            {
                // The poller picks the PR up later; the hook still answers 202.
                lf.CreateLogger("Hook").LogWarning("hook handling failed: {Type}", e.GetType().Name);
            }
        }
        return Results.Accepted();
    }

    /// <summary>
    /// "Pull request commented on": the repository and PR are under resource.pullRequest, the text under resource.comment. Only
    /// a "/ask" comment is queued, and only the ids are kept; the worker reads the thread again from Azure DevOps.
    /// </summary>
    private static IResult HandleComment(JsonElement root, AskQueue ask)
    {
        if (!root.TryGetProperty("resource", out var res) || res.ValueKind != JsonValueKind.Object
            || !res.TryGetProperty("pullRequest", out var pr) || pr.ValueKind != JsonValueKind.Object
            || !res.TryGetProperty("comment", out var comment) || comment.ValueKind != JsonValueKind.Object)
            return Results.BadRequest();
        string? repoId = pr.TryGetProperty("repository", out var r) && r.ValueKind == JsonValueKind.Object
            && r.TryGetProperty("id", out var idEl) && idEl.ValueKind == JsonValueKind.String ? idEl.GetString() : null;
        if (repoId is null || !PathRules.IsSafeRepoId(repoId)
            || !pr.TryGetProperty("pullRequestId", out var pe) || !pe.TryGetInt32(out var prId) || prId < 1)
            return Results.BadRequest();
        var content = comment.TryGetProperty("content", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() : null;
        if (AskService.QuestionOf(content) is not null) ask.Enqueue(repoId, prId);
        return Results.Accepted();
    }

    public static bool Authorized(string header, AdoOptions o)
    {
        string user = "", pass = "";
        if (header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var text = Encoding.UTF8.GetString(Convert.FromBase64String(header[6..].Trim()));
                var i = text.IndexOf(':');
                if (i >= 0) { user = text[..i]; pass = text[(i + 1)..]; }
            }
            catch (FormatException) { }
        }
        // Hash first so the comparison has a fixed length and takes constant time; & keeps both checks running.
        // Not configured yet: empty equals empty must never let a request in.
        if (o.HookUser.Length == 0 || o.HookPassword.Length == 0) return false;
        return Same(user, o.HookUser) & Same(pass, o.HookPassword);
    }

    private static bool Same(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(a)), SHA256.HashData(Encoding.UTF8.GetBytes(b)));
}
