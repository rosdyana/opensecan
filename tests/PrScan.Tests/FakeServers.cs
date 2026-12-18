using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace PrScan.Tests;

public sealed record Req(string Method, string Path, string? Auth, string Body, string? ApiKey = null);
public sealed record StatusPost(string State, string Description, string TargetUrl, int? IterationId);

/// <summary>Minimal loopback server that hosts a handler and reports its address.</summary>
public abstract class LoopbackServer : IAsyncDisposable
{
    private WebApplication? _app;
    public string Url { get; private set; } = "";
    public List<Req> Requests { get; } = [];
    private readonly object _lock = new();

    protected abstract Task HandleAsync(HttpContext ctx, string body);

    public async Task<T> StartAsync<T>() where T : LoopbackServer
    {
        var b = WebApplication.CreateSlimBuilder();
        b.Logging.ClearProviders();
        b.WebHost.UseKestrel(o => o.Listen(IPAddress.Loopback, 0));
        _app = b.Build();
        _app.Run(async ctx =>
        {
            string body;
            using (var sr = new StreamReader(ctx.Request.Body, Encoding.UTF8)) body = await sr.ReadToEndAsync();
            lock (_lock) Requests.Add(new Req(ctx.Request.Method, ctx.Request.Path + ctx.Request.QueryString, ctx.Request.Headers.Authorization.ToString(), body, ctx.Request.Headers["x-api-key"].ToString()));
            await HandleAsync(ctx, body);
        });
        await _app.StartAsync();
        Url = _app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First().Replace("localhost", "127.0.0.1");
        return (T)this;
    }

    public Req[] Snapshot() { lock (_lock) return Requests.ToArray(); }

    public async ValueTask DisposeAsync()
    {
        var app = _app;
        _app = null;
        if (app is not null) { await app.StopAsync(); await app.DisposeAsync(); }
    }

    protected static async Task Json(HttpContext ctx, object? o, int status = 200)
    {
        ctx.Response.StatusCode = status;
        ctx.Response.ContentType = "application/json";
        await ctx.Response.WriteAsync(o is string s ? s : JsonSerializer.Serialize(o));
    }
}

/// <summary>Just enough of Azure DevOps Server for the scanner, with hooks to break things on purpose.</summary>
public sealed class FakeAdo : LoopbackServer
{
    public const string BotId = "bot-0001";
    public string RepoId = "11111111-1111-1111-1111-111111111111";
    public string Project = "proj";
    public int PrId = 7;
    public string PrStatus = "active";
    public bool Draft;
    public string Title = "Add feature";
    public string Description = "Adds a feature.";
    public string SourceCommit = "", TargetCommit = "";
    public string SourceRef = "refs/heads/feature", TargetRef = "refs/heads/main";
    public int Iterations = 2;
    public Dictionary<string, int> Changes = new() { ["/src/app.cs"] = 11, ["/src/util.cs"] = 12 };
    public List<JsonObject> Threads { get; } = [];
    public List<StatusPost> Statuses { get; } = [];
    public Func<HttpContext, bool>? Intercept;
    public bool LoseNextThreadResponse, LoseNextCommentResponse;
    private int _nextThread = 100, _nextComment = 500;
    private readonly object _l = new();

    public static Task<FakeAdo> CreateAsync() => new FakeAdo().StartAsync<FakeAdo>();

    public JsonObject Pr() => new()
    {
        ["pullRequestId"] = PrId, ["status"] = PrStatus, ["isDraft"] = Draft, ["title"] = Title, ["description"] = Description,
        ["sourceRefName"] = SourceRef, ["targetRefName"] = TargetRef,
        ["lastMergeSourceCommit"] = new JsonObject { ["commitId"] = SourceCommit },
        ["lastMergeTargetCommit"] = new JsonObject { ["commitId"] = TargetCommit },
        ["repository"] = new JsonObject { ["id"] = RepoId, ["name"] = "repo", ["project"] = new JsonObject { ["id"] = "p1", ["name"] = Project } },
        ["createdBy"] = new JsonObject { ["id"] = "human-1", ["displayName"] = "Dev" },
    };

    public JsonObject? Thread(int id) { lock (_l) return Threads.FirstOrDefault(t => (int)t["id"]! == id); }

    /// <summary>A person changes a thread's status (and leaves a system comment like Azure DevOps does).</summary>
    public void PersonSetsStatus(int threadId, string status, string who = "Alice")
    {
        lock (_l)
        {
            var t = Threads.First(t => (int)t["id"]! == threadId);
            t["status"] = status;
            ((JsonArray)t["comments"]!).Add(new JsonObject
            {
                ["id"] = _nextComment++, ["commentType"] = "system", ["content"] = $"{who} changed the status to {status}",
                ["author"] = new JsonObject { ["id"] = "human-2", ["displayName"] = who },
            });
        }
    }

    /// <summary>A person deletes the last comment of a thread: Azure DevOps keeps it, flagged deleted and without its content.</summary>
    public void DeleteLastComment(int threadId)
    {
        lock (_l)
        {
            var c = (JsonObject)((JsonArray)Threads.First(t => (int)t["id"]! == threadId)["comments"]!).Last()!;
            c.Remove("content");
            c["isDeleted"] = true;
        }
    }

    /// <summary>Texts of the replies the bot left in a thread (everything after the first comment that is not a system note).</summary>
    public List<string> Replies(int threadId)
    {
        lock (_l)
            return ((JsonArray)Threads.First(t => (int)t["id"]! == threadId)["comments"]!).Skip(1)
                .Where(c => c!["commentType"]!.ToString() == "text" && c["content"] is not null).Select(c => c!["content"]!.ToString()).ToList();
    }

    public List<JsonObject> FindingThreads() { lock (_l) return Threads.Where(t => ((JsonObject)t["properties"]!).ContainsKey("PrScan.Fingerprint") && t["properties"]!["PrScan.Kind"]!["$value"]!.ToString() == "finding").ToList(); }
    public List<JsonObject> SummaryThreads() { lock (_l) return Threads.Where(t => t["properties"] is JsonObject p && p["PrScan.Kind"]?["$value"]?.ToString() == "summary").ToList(); }

    protected override async Task HandleAsync(HttpContext ctx, string body)
    {
        if (Intercept?.Invoke(ctx) == true) return;
        var path = ctx.Request.Path.Value!;
        var m = ctx.Request.Method;
        if (path == "/_apis/connectionData") { await Json(ctx, new { authenticatedUser = new { id = BotId, displayName = "Scan Bot" } }); return; }
        if (path == "/_apis/git/repositories") { await Json(ctx, new { value = new[] { new { id = RepoId, name = "repo", project = new { name = Project } } } }); return; }

        var prefix = $"/_apis/git/repositories/{RepoId}/pullrequests";
        if (!path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) { await Json(ctx, new { }, 404); return; }
        var rest = path[prefix.Length..];

        if (rest == "") { await Json(ctx, new { value = PrStatus == "active" ? new[] { Pr() } : [] }); return; }
        if (rest == $"/{PrId}") { await Json(ctx, Pr().ToJsonString()); return; }
        if (rest == $"/{PrId}/iterations") { await Json(ctx, new { value = Enumerable.Range(1, Iterations).Select(i => new { id = i }) }); return; }
        if (rest.StartsWith($"/{PrId}/iterations/") && rest.EndsWith("/changes"))
        {
            await Json(ctx, new { changeEntries = Changes.Select(c => new { changeTrackingId = c.Value, changeId = c.Value, item = new { path = c.Key } }) });
            return;
        }
        if (rest == $"/{PrId}/statuses" && m == "POST")
        {
            var j = JsonNode.Parse(body)!;
            lock (_l) Statuses.Add(new StatusPost(j["state"]!.ToString(), j["description"]!.ToString(), j["targetUrl"]!.ToString(), j["iterationId"]?.GetValue<int>()));
            await Json(ctx, new { id = 1 });
            return;
        }
        if (rest == $"/{PrId}/threads" && m == "GET")
        {
            string json; lock (_l) json = new JsonObject { ["value"] = new JsonArray(Threads.Select(t => (JsonNode?)JsonNode.Parse(t.ToJsonString())).ToArray()) }.ToJsonString();
            await Json(ctx, json);
            return;
        }
        if (rest == $"/{PrId}/threads" && m == "POST")
        {
            var j = JsonNode.Parse(body)!.AsObject();
            JsonObject t;
            lock (_l)
            {
                var content = j["comments"]![0]!["content"]!.ToString();
                t = new JsonObject
                {
                    ["id"] = _nextThread++, ["status"] = j["status"]?.ToString() ?? "active",
                    ["threadContext"] = j["threadContext"]?.DeepClone(), ["pullRequestThreadContext"] = j["pullRequestThreadContext"]?.DeepClone(),
                    ["properties"] = j["properties"]?.DeepClone() ?? new JsonObject(),
                    ["comments"] = new JsonArray(new JsonObject
                    {
                        ["id"] = _nextComment++, ["content"] = content, ["commentType"] = "text",
                        ["author"] = new JsonObject { ["id"] = BotId, ["displayName"] = "Scan Bot" },
                    }),
                };
                Threads.Add(t);
            }
            if (LoseNextThreadResponse) { LoseNextThreadResponse = false; await Json(ctx, new { }, 500); return; }
            await Json(ctx, t.ToJsonString());
            return;
        }
        var cm = System.Text.RegularExpressions.Regex.Match(rest, $@"^/{PrId}/threads/(\d+)/comments$");
        if (cm.Success && m == "POST")
        {
            var j = JsonNode.Parse(body)!.AsObject();
            lock (_l)
            {
                var t = Threads.First(x => (int)x["id"]! == int.Parse(cm.Groups[1].Value));
                ((JsonArray)t["comments"]!).Add(new JsonObject
                {
                    ["id"] = _nextComment++, ["content"] = j["content"]!.ToString(), ["commentType"] = "text",
                    ["author"] = new JsonObject { ["id"] = BotId, ["displayName"] = "Scan Bot" },
                });
            }
            if (LoseNextCommentResponse) { LoseNextCommentResponse = false; await Json(ctx, new { }, 500); return; }
            await Json(ctx, new { });
            return;
        }
        var tm = System.Text.RegularExpressions.Regex.Match(rest, $@"^/{PrId}/threads/(\d+)(?:/comments/(\d+))?$");
        if (tm.Success && m == "PATCH")
        {
            var j = JsonNode.Parse(body)!.AsObject();
            lock (_l)
            {
                var t = Threads.First(x => (int)x["id"]! == int.Parse(tm.Groups[1].Value));
                if (tm.Groups[2].Success)
                {
                    var c = ((JsonArray)t["comments"]!).First(x => (int)x!["id"]! == int.Parse(tm.Groups[2].Value))!;
                    c["content"] = j["content"]!.ToString();
                }
                else t["status"] = j["status"]!.ToString();
            }
            await Json(ctx, new { });
            return;
        }
        await Json(ctx, new { }, 404);
    }
}

public sealed record LlmReply(int Status, string Body, int DelayMs = 0)
{
    public static LlmReply ToolCalls(params (string Name, object Args)[] calls) => Raw(new
    {
        choices = new[] { new { finish_reason = "tool_calls", message = new { role = "assistant", content = (string?)null,
            tool_calls = calls.Select((c, i) => new { id = $"call_{Guid.NewGuid():N}", type = "function", function = new { name = c.Name, arguments = JsonSerializer.Serialize(c.Args) } }).ToArray() } } },
        usage = new { prompt_tokens = 1000, completion_tokens = 200 },
    });

    public static LlmReply ToolCallRawArgs(string name, string rawArguments) => Raw(new
    {
        choices = new[] { new { finish_reason = "tool_calls", message = new { role = "assistant", content = (string?)null,
            tool_calls = new[] { new { id = "call_raw", type = "function", function = new { name, arguments = rawArguments } } } } } },
        usage = new { prompt_tokens = 1000, completion_tokens = 20 },
    });

    public static LlmReply Text(string text, string finish = "stop") => Raw(new
    {
        choices = new[] { new { finish_reason = finish, message = new { role = "assistant", content = text } } },
        usage = new { prompt_tokens = 500, completion_tokens = 20 },
    });

    public static LlmReply Refusal() => Raw(new
    {
        choices = new[] { new { finish_reason = "stop", message = new { role = "assistant", content = (string?)null, refusal = "I cannot help with that." } } },
    });

    public static LlmReply Raw(object o, int delayMs = 0) => new(200, JsonSerializer.Serialize(o), delayMs);
    public static LlmReply Delayed(LlmReply r, int ms) => r with { DelayMs = ms };

    /// <summary>A review answer whose one summary bullet is the given text (its file is not in the PR, so the reviewer attributes it to the part's first file).</summary>
    public static LlmReply Submit(string summary, object[] findings) =>
        Submit(summary.Length == 0 ? [] : [("unknown", summary)], [], findings);

    public static LlmReply Submit((string File, string Text)[] changes, (string File, string Why)[] risks, object[] findings) =>
        ToolCalls(("submit_review", new
        {
            what_changed = changes.Select(c => new { file = c.File, text = c.Text }).ToArray(),
            risky_areas = risks.Select(r => new { file = r.File, why = r.Why }).ToArray(),
            findings,
        }));

    public static LlmReply Checks(params (long Id, string Verdict, string Reason)[] answers) =>
        ToolCalls(("submit_checks", new { results = answers.Select(a => new { id = a.Id, verdict = a.Verdict, reason = a.Reason }).ToArray() }));

    /// <summary>The second check's answers: id, "confirmed" or "rejected", reason, and the evidence of a rejection.</summary>
    public static LlmReply Verdicts(params (int Id, string Verdict, string Reason, string? File, int? Line)[] answers) =>
        ToolCalls(("submit_verification", new { results = answers.Select(a => new { id = a.Id, verdict = a.Verdict, reason = a.Reason, evidence_file = a.File, evidence_line = a.Line }).ToArray() }));

    public static object Finding(string severity, string file, int line, string title, string category = "bug", string explanation = "Explained.", string? suggestion = "Fix it.", long? knownId = null, (string File, int Line)? duplicateOf = null) =>
        new { severity, category, file, line, title, explanation, suggestion, known_id = knownId, duplicate_of_file = duplicateOf?.File, duplicate_of_line = duplicateOf?.Line };
}

/// <summary>OpenAI-compatible chat/completions server. The script decides each reply from the request.</summary>
public sealed class FakeLlm : LoopbackServer
{
    public Func<JsonNode, int, LlmReply> Script = (_, _) => LlmReply.Submit("ok", []);

    /// <summary>Answers requests of the separate check of earlier findings; by default it answers nothing, so findings stay open.</summary>
    public Func<JsonNode, int, LlmReply> CheckScript = (_, _) => LlmReply.Checks();

    /// <summary>Answers requests of the second check of new critical and high findings; by default it answers nothing, so findings stay confirmed.</summary>
    public Func<JsonNode, int, LlmReply> VerifyScript = (_, _) => LlmReply.Verdicts();
    private int _inFlight, _maxInFlight;
    public int MaxConcurrent => _maxInFlight;

    public static bool IsCheck(JsonNode req) => HasTool(req, "submit_checks");
    public static bool IsVerify(JsonNode req) => HasTool(req, "submit_verification");
    private static bool HasTool(JsonNode req, string name) => req["tools"]?.AsArray().Any(t => t?["function"]?["name"]?.ToString() == name) == true;
    public int CheckCalls => Bodies.Count(b => b.Contains("submit_checks", StringComparison.Ordinal));
    public int VerifyCalls => Bodies.Count(b => b.Contains("submit_verification", StringComparison.Ordinal));
    public int ReviewCalls => Bodies.Count(b => !b.Contains("submit_checks", StringComparison.Ordinal) && !b.Contains("submit_verification", StringComparison.Ordinal));
    private int _calls;
    public int Calls => _calls;
    public int RetryAfterSeconds { get; set; }
    public List<string> Bodies { get; } = [];
    public static Task<FakeLlm> CreateAsync() => new FakeLlm().StartAsync<FakeLlm>();
    public string BaseUrl => Url + "/v1";

    /// <summary>All message texts of request i, decoded (the raw JSON body escapes characters like &lt; and quotes).</summary>
    public string Decoded(int i) => string.Join("\n", JsonNode.Parse(Bodies[i])!["messages"]!.AsArray().Select(m => m!["content"]?.ToString() ?? ""));

    protected override async Task HandleAsync(HttpContext ctx, string body)
    {
        int n = Interlocked.Increment(ref _calls) - 1;
        lock (Bodies) Bodies.Add(body);
        var req = JsonNode.Parse(body)!;
        var reply = IsCheck(req) ? CheckScript(req, n) : IsVerify(req) ? VerifyScript(req, n) : Script(req, n);
        var now = Interlocked.Increment(ref _inFlight);
        int seen;
        while ((seen = Volatile.Read(ref _maxInFlight)) < now && Interlocked.CompareExchange(ref _maxInFlight, now, seen) != seen) { }
        try
        {
            if (reply.DelayMs > 0) { try { await Task.Delay(reply.DelayMs, ctx.RequestAborted); } catch (OperationCanceledException) { return; } }
        }
        finally { Interlocked.Decrement(ref _inFlight); }
        if (reply.Status == 429 && RetryAfterSeconds > 0) ctx.Response.Headers.RetryAfter = RetryAfterSeconds.ToString();
        await Json(ctx, reply.Body, reply.Status);
    }

    /// <summary>Ids of the earlier findings a check request asks about.</summary>
    public static int[] VerifyIds(JsonNode req) =>
        System.Text.RegularExpressions.Regex.Matches(req["messages"]!.ToJsonString(), @"- id (\d+):").Select(m => int.Parse(m.Groups[1].Value)).Distinct().ToArray();

    public static long[] EarlierIds(JsonNode req) =>
        System.Text.RegularExpressions.Regex.Matches(req["messages"]!.ToJsonString(), @"- id (\d+):").Select(m => long.Parse(m.Groups[1].Value)).Distinct().ToArray();
}
