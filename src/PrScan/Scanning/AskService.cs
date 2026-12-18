using System.Text.Json;
using System.Text.RegularExpressions;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanners;

namespace PrScan.Scanning;

/// <summary>
/// F41: a person replies "/ask ..." in a finding thread of ours and PrScan answers in the same thread. The hook and the poller only
/// queue the PR; this reads the threads again, so nothing in a payload is trusted. One answer per comment, ever.
/// </summary>
public sealed partial class AskService(
    RepoStore repos, FindingStore findings, AskStore store, AuditStore audit, IAdoClient ado, BotIdentity self, GitService git,
    IProviderRegistry providers, TimeProvider time, ILogger<AskService> log) : IDisposable
{
    public const int MaxAnswersPerThread = 5, MaxAnswersPerRepoPerDay = 50;
    public static readonly TimeSpan MaxAge = TimeSpan.FromHours(24);
    public const string NoAiText = "AI is not enabled for this repository in PrScan.";
    public const string Prefix = "**AI answer** (written by a language model, it can be wrong; check the code before you act on it)";

    private readonly SemaphoreSlim _one = new(1, 1);

    public void Dispose() => _one.Dispose();

    private static string Marker(int commentId) => $"<!-- prscan:ask:{commentId} -->";

    /// <summary>The question when the comment starts with /ask (case-insensitive, after trimming), else null.</summary>
    public static string? QuestionOf(string? content)
    {
        var m = AskStart().Match((content ?? "").Trim());
        return m.Success ? m.Groups[1].Value.Trim() : null;
    }

    [GeneratedRegex(@"^/ask(?:\s+([\s\S]*))?$", RegexOptions.IgnoreCase, 1000)]
    private static partial Regex AskStart();

    public async Task ProcessPrAsync(string repoId, int prId, CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try { await ProcessCoreAsync(repoId, prId, ct); }
        finally { _one.Release(); }
    }

    private async Task ProcessCoreAsync(string repoId, int prId, CancellationToken ct)
    {
        var repo = await repos.GetAsync(repoId, ct);
        if (repo is null || !repo.Enabled) return;
        var rows = (await findings.ListForPrAsync(repoId, prId, ct)).Where(r => r.ThreadId is not null).ToList();
        if (rows.Count == 0) return; // nothing of ours to ask about: no Azure DevOps call

        var ourId = await self.GetAsync(ct);
        var threads = (await ado.ListThreadsAsync(repoId, prId, ct))
            .Where(t => BotIdentity.IsOurs(t, ourId) && t.Prop(ThreadSync.KindProp) == "finding").ToList();
        var now = time.GetUtcNow();
        AdoPullRequest? pr = null;

        foreach (var thread in threads)
        {
            var row = rows.FirstOrDefault(r => r.ThreadId == thread.Id);
            if (row is null) continue;
            foreach (var comment in (thread.Comments ?? []).Skip(1).ToList())
            {
                ct.ThrowIfCancellationRequested();
                if (comment.IsDeleted == true || comment.Author?.Id is not { Length: > 0 } author || author == ourId) continue;
                if (comment.CommentType is not (null or "text")) continue;
                var question = QuestionOf(comment.Content);
                if (question is null || question.Length == 0) continue;
                // Switching the feature on must not answer a backlog.
                if (comment.PublishedDate is not { } at || now - at > MaxAge) continue; // no date: not answered (fail closed)
                if (await store.HandledAsync(repoId, prId, thread.Id, comment.Id, ct)) continue;

                var asker = comment.Author?.DisplayName is { Length: > 0 } n ? n : "unknown";
                // A crash between posting and saving leaves our reply with its marker in the thread: that is an answer.
                if (thread.Comments!.Any(c => c.Author?.Id == ourId && c.Content?.Contains(Marker(comment.Id), StringComparison.Ordinal) == true))
                {
                    await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "answer", asker, now, ct: ct);
                    continue;
                }

                try
                {
                    if (pr is null && !repo.BuiltInOnly)
                    {
                        pr = await ado.GetPullRequestAsync(repoId, prId, ct);
                        if (pr is null || pr.Status != "active") return;
                    }
                    await HandleOneAsync(repo, pr, row, thread, comment, asker, question, ourId, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // Never retried: a failing answer must not be paid for again at every poll.
                    log.LogWarning("answering a question in thread {Thread} failed: {Type}", thread.Id, e.GetType().Name);
                    if (await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "error", asker, time.GetUtcNow(), ct: ct))
                        await TryReplyAsync(repoId, prId, thread, comment.Id, "I could not answer this question right now. Ask again later.", ourId, ct);
                }
            }
        }
    }

    private async Task HandleOneAsync(RepoRow repo, AdoPullRequest? pr, FindingRow row, AdoThread thread, AdoComment comment, string asker,
        string question, string ourId, CancellationToken ct)
    {
        var (repoId, prId) = (repo.Id, row.PrId);
        var now = time.GetUtcNow();
        var dayStart = new DateTimeOffset(now.UtcDateTime.Date, TimeSpan.Zero);

        if (repo.BuiltInOnly)
        {
            if (await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "noai", asker, now, ct: ct))
                await ReplyAsync(repoId, prId, thread.Id, comment.Id, NoAiText, ourId, ct);
            return;
        }

        if (await store.AnswersInThreadAsync(repoId, prId, thread.Id, ct) >= MaxAnswersPerThread
            || await store.AnswersInRepoSinceAsync(repoId, dayStart, ct) >= MaxAnswersPerRepoPerDay)
        {
            // One notice per thread and day; the comment is recorded either way, so it is never answered later.
            var notice = !await store.LimitNoticeSinceAsync(repoId, prId, thread.Id, dayStart, ct);
            if (await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, notice ? "limit" : "skipped", asker, now, ct: ct) && notice)
                await ReplyAsync(repoId, prId, thread.Id, comment.Id,
                    $"The limit for questions was reached ({MaxAnswersPerThread} answers per thread, {MaxAnswersPerRepoPerDay} per repository per day). Try again tomorrow.", ourId, ct);
            return;
        }

        ILlmProvider provider;
        try { provider = providers.Resolve(repo.Provider); }
        catch (LlmException)
        {
            if (await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "noai", asker, now, ct: ct))
                await ReplyAsync(repoId, prId, thread.Id, comment.Id, NoAiText, ourId, ct);
            return;
        }

        var truncated = question.Length > AskPrompts.MaxQuestionChars;
        if (truncated) question = question[..AskPrompts.MaxQuestionChars];

        var pull = pr!;
        var fork = pull.ForkSource?.Repository;
        var fetched = await git.FetchAsync(new GitFetchRequest(
            repoId, pull.Repository.Project?.Name ?? repo.Project,
            fork?.Id ?? repoId, fork?.Project?.Name ?? pull.Repository.Project?.Name ?? repo.Project,
            prId, pull.SourceRefName, pull.TargetRefName, pull.SourceCommit), ct);

        var id = Prompts.NewDelimiterId();
        var user = AskPrompts.User(id, row.File, row.Line, row.Severity, row.Title, row.Body, row.Suggestion, question, truncated);
        var budget = new ScanBudget(new ScanOptions { MaxToolCalls = AskPrompts.MaxToolCalls, MaxTotalTokens = AskPrompts.MaxTotalTokens });
        string answer;
        try
        {
            var session = provider.Start(AskPrompts.System(), AskPrompts.Tools);
            answer = await ToolLoop.RunAsync(new LoopSpec<string>(session, user, AskPrompts.SubmitName, ValidateAnswer,
                git.OpenReader(repoId, fetched.SourceSha), budget, provider.Limits), ct);
        }
        catch (ScanFailedException)
        {
            // The tokens that were spent still count.
            await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "error", asker, time.GetUtcNow(), provider.Name, provider.Model, budget.InputTokens, budget.OutputTokens, ct);
            await TryReplyAsync(repoId, prId, thread, comment.Id, "I could not produce an answer for this question. Try asking it more narrowly.", ourId, ct);
            return;
        }

        answer = SecretRedactor.Redact(answer);
        if (answer.Length > AskPrompts.MaxAnswerChars) answer = answer[..AskPrompts.MaxAnswerChars].TrimEnd() + "\n\n(answer cut)";
        var text = Prefix + "\n\n" + MarkdownSanitizer.Neutralize(answer);
        await ReplyAsync(repoId, prId, thread.Id, comment.Id, text, ourId, ct);
        await store.TryAddAsync(repoId, prId, thread.Id, comment.Id, "answer", asker, time.GetUtcNow(), provider.Name, provider.Model, budget.InputTokens, budget.OutputTokens, ct);
        await audit.AddAsync(asker, "ask", $"{repoId}#{prId} thread {thread.Id} comment {comment.Id}", ct);
    }

    private static (string? Ok, List<string> Errors) ValidateAnswer(JsonElement input)
    {
        if (input.ValueKind == JsonValueKind.Object && input.TryGetProperty("answer", out var a) && a.ValueKind == JsonValueKind.String
            && a.GetString() is { } s && !string.IsNullOrWhiteSpace(s))
            return (s.Trim(), []);
        return (null, ["answer must be a non-empty string"]);
    }

    private Task ReplyAsync(string repoId, int prId, int threadId, int commentId, string text, string ourId, CancellationToken ct) =>
        ado.AddCommentAsync(repoId, prId, threadId, text + "\n\n<sub>PR scan</sub>\n" + Marker(commentId), ct);

    private async Task TryReplyAsync(string repoId, int prId, AdoThread thread, int commentId, string text, string ourId, CancellationToken ct)
    {
        try { await ReplyAsync(repoId, prId, thread.Id, commentId, text, ourId, ct); }
        catch (Exception e) when (e is not OperationCanceledException) { log.LogWarning("posting a reply in thread {Thread} failed: {Type}", thread.Id, e.GetType().Name); }
    }
}
