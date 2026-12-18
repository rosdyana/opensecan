using System.Text.Json.Nodes;
using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Tests;

public class GitAndToolTests : IAsyncLifetime
{
    private Harness _h = null!;
    private ICodeReader _reader = null!;
    public async ValueTask InitializeAsync()
    {
        _h = await Harness.CreateAsync();
        var git = _h.Get<GitService>();
        var fetched = await git.FetchAsync(new GitFetchRequest(_h.Ado.RepoId, "proj", _h.Ado.RepoId, "proj", 7, "refs/heads/feature", "refs/heads/main", _h.FeatureSha), default);
        Assert.Equal(_h.FeatureSha, fetched.SourceSha);
        Assert.Equal(_h.MainSha, fetched.MergeBase);
        _reader = git.OpenReader(_h.Ado.RepoId, fetched.SourceSha);
    }
    public ValueTask DisposeAsync() => _h.DisposeAsync();

    [Fact]
    public async Task Fetch_is_bare_with_no_working_tree_and_diff_is_merge_base_to_source()
    {
        var repo = _h.Get<GitService>().RepoPath(_h.Ado.RepoId);
        Assert.True(File.Exists(Path.Combine(repo, "HEAD")));
        Assert.False(Directory.Exists(Path.Combine(repo, ".git")));
        Assert.False(File.Exists(Path.Combine(repo, "src", "app.cs")));
        var git = _h.Get<GitService>();
        var changes = await git.ListChangesAsync(_h.Ado.RepoId, _h.MainSha, _h.FeatureSha, 1_000_000, default);
        Assert.Equal(["package-lock.json", "src/app.cs", "src/util.cs"], changes.Select(c => c.Path).Order());
        var d = await git.DiffPathsAsync(_h.Ado.RepoId, _h.MainSha, _h.FeatureSha, ["src/app.cs", "src/util.cs"], 1_000_000, default);
        var files = DiffParser.Parse(d.Text);
        Assert.Equal(["src/app.cs", "src/util.cs"], files.Select(f => f.Path).Order());
    }

    [Fact]
    public async Task Outdated_when_the_fetched_commit_is_not_the_expected_one()
    {
        await Assert.ThrowsAsync<OutdatedCommitException>(() => _h.Get<GitService>().FetchAsync(
            new GitFetchRequest(_h.Ado.RepoId, "proj", _h.Ado.RepoId, "proj", 7, "refs/heads/feature", "refs/heads/main", _h.MainSha), default));
    }

    [Fact]
    public async Task Production_git_refuses_file_remotes()
    {
        var git = new GitService(new ProcessGitRunner(), new AdoGitRemoteResolver("https://ado.example"),
            _h.Get<IOptions<PrScanOptions>>(), Microsoft.Extensions.Logging.Abstractions.NullLogger<GitService>.Instance);
        var resolver = new LocalResolver(() => _h.Git.GitDir);
        var bad = new GitService(new ProcessGitRunner(), new FileLikeProd(_h.Git.GitDir), _h.Get<IOptions<PrScanOptions>>(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<GitService>.Instance);
        var ex = await Assert.ThrowsAsync<GitException>(() => bad.FetchAsync(
            new GitFetchRequest("abc", "p", "abc", "p", 1, "refs/heads/feature", "refs/heads/main", _h.FeatureSha), default));
        Assert.Contains("https", ex.Message);
        Assert.NotNull(git); Assert.NotNull(resolver);
    }

    private sealed class FileLikeProd(string path) : IGitRemoteResolver
    {
        public GitRemote Resolve(string project, string repoId) => new(path, AllowFileProtocol: false);
    }

    [Fact]
    public async Task Read_file_numbers_lines_and_caps_at_400()
    {
        var o = await _reader.ReadFileAsync("src/app.cs", 1, 3, default);
        Assert.False(o.IsError);
        Assert.Contains("1: using System;", o.Text);
        Assert.DoesNotContain("4:", o.Text.Replace("lines 1-3 of", ""));
        var big = string.Join("\n", Enumerable.Range(1, 1000).Select(i => "line" + i));
        var sha = _h.PushFeature("big", ("big.txt", big));
        await _h.Get<GitService>().FetchAsync(new GitFetchRequest(_h.Ado.RepoId, "proj", _h.Ado.RepoId, "proj", 7, "refs/heads/feature", "refs/heads/main", sha), default);
        var r = _h.Get<GitService>().OpenReader(_h.Ado.RepoId, sha);
        var o2 = await r.ReadFileAsync("big.txt", null, null, default);
        Assert.Contains("400: line400", o2.Text);
        Assert.DoesNotContain("401: line401", o2.Text);
    }

    [Fact]
    public async Task Search_and_list_dir_work_and_are_literal_by_default()
    {
        var s = await _reader.SearchAsync("Console\\.Read", null, default);
        Assert.Contains("src/app.cs:", s.Text);
        Assert.Contains("no matches", (await _reader.SearchAsync("zzzzqqq", null, default)).Text);
        Assert.Contains("src/util.cs", (await _reader.SearchAsync("class Util", "src/**", default)).Text);
        var l = await _reader.ListDirAsync("src", default);
        Assert.Contains("app.cs", l.Text);
        var root = await _reader.ListDirAsync("", default);
        Assert.Contains("src/", root.Text);
    }

    [Theory]
    [InlineData("../../etc/passwd")] [InlineData("/etc/passwd")] [InlineData("src/../../x")] [InlineData("src\\app.cs")]
    [InlineData("-p")] [InlineData(":(top)src/app.cs")] [InlineData("--output=/tmp/x")] [InlineData("src/app.cs\0x")]
    public async Task Tools_reject_traversal_and_option_injection(string path)
    {
        Assert.True((await _reader.ReadFileAsync(path, null, null, default)).IsError);
        Assert.True((await _reader.ListDirAsync(path, default)).IsError);
        Assert.True((await _reader.SearchAsync("x", path, default)).IsError);
    }

    [Fact]
    public async Task A_pattern_that_looks_like_an_option_is_only_a_pattern()
    {
        var marker = Path.Combine(_h.Dir, "pwned");
        var o = await _reader.SearchAsync("--open-files-in-pager=touch " + marker, null, default);
        Assert.False(File.Exists(marker));
        Assert.True(o.IsError || o.Text == "no matches");
        var o2 = await _reader.SearchAsync("-e", null, default);
        Assert.False(File.Exists(marker));
        Assert.NotNull(o2);
    }

    [Fact]
    public async Task Symlinks_are_shown_not_followed()
    {
        _h.Git.Run("checkout", "-q", "feature");
        File.CreateSymbolicLink(Path.Combine(_h.Git.Work, "link"), "/etc/hostname");
        _h.Git.Run("add", "-A"); _h.Git.Run("commit", "-q", "-m", "link");
        var sha = _h.Git.Rev("HEAD");
        _h.Git.Run("checkout", "-q", "main");
        await _h.Get<GitService>().FetchAsync(new GitFetchRequest(_h.Ado.RepoId, "proj", _h.Ado.RepoId, "proj", 7, "refs/heads/feature", "refs/heads/main", sha), default);
        var o = await _h.Get<GitService>().OpenReader(_h.Ado.RepoId, sha).ReadFileAsync("link", null, null, default);
        Assert.Contains("symlink to: /etc/hostname", o.Text);
    }

    [Fact]
    public async Task File_changed_between_commits_and_unknown_old_commit()
    {
        var git = _h.Get<GitService>();
        var paths = await git.ChangedPathsBetweenAsync(_h.Ado.RepoId, _h.MainSha, _h.FeatureSha, default);
        Assert.Contains("src/app.cs", paths!);
        Assert.DoesNotContain("README.md", paths!);
        Assert.Null(await git.ChangedPathsBetweenAsync(_h.Ado.RepoId, new string('a', 40), _h.FeatureSha, default));
        Assert.True(await git.CommitExistsAsync(_h.Ado.RepoId, _h.FeatureSha, default));
        Assert.False(await git.CommitExistsAsync(_h.Ado.RepoId, new string('a', 40), default));
        var diff = await git.FileDiffBetweenAsync(_h.Ado.RepoId, _h.MainSha, _h.FeatureSha, "src/app.cs", 4000, default);
        Assert.Contains("SELECT", diff!);
        Assert.Contains("SELECT", (await git.ReadTextAsync(_h.Ado.RepoId, _h.FeatureSha, "src/app.cs", default))!);
        Assert.Null(await git.ReadTextAsync(_h.Ado.RepoId, _h.FeatureSha, "missing.cs", default));
    }

    [Fact]
    public async Task Runner_times_out_and_caps_output()
    {
        var runner = new ProcessGitRunner();
        var env = GitEnvironment.Build(_h.Dir + "/data", "https://x", "p", null);
        var capped = await runner.RunAsync(new GitCommand(["--git-dir", _h.Git.GitDir, "log", "--format=%H%n%B", "-n", "1000"], env, TimeSpan.FromSeconds(20), 10), default);
        Assert.True(capped.Truncated);
        Assert.True(capped.Stdout.Length <= 10);
        var ex = await Assert.ThrowsAsync<GitException>(() => runner.RunAsync(new GitCommand(["--git-dir", _h.Git.GitDir, "-c", "alias.sleepy=!sleep 30", "sleepy"], env, TimeSpan.FromMilliseconds(300), 1000), default));
        Assert.Contains("timed out", ex.Message);
    }
}

public class AdoClientTests : IAsyncLifetime
{
    private Harness _h = null!;
    public async ValueTask InitializeAsync() => _h = await Harness.CreateAsync(standardRepo: false);
    public ValueTask DisposeAsync() => _h.DisposeAsync();

    [Fact]
    public async Task Sends_basic_auth_with_empty_user_and_the_pat_only_to_the_collection()
    {
        await _h.Get<IAdoClient>().GetSelfAsync(default);
        var req = _h.Ado.Snapshot().Single();
        var expected = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(":" + Harness.Pat));
        Assert.Equal(expected, req.Auth);
    }

    [Fact]
    public async Task Redirects_are_not_followed_so_the_pat_never_reaches_another_host()
    {
        await using var other = await FakeAdo.CreateAsync();
        _h.Ado.Intercept = ctx => { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = other.Url + "/steal"; return true; };
        var ex = await Assert.ThrowsAsync<AdoException>(() => _h.Get<IAdoClient>().GetSelfAsync(default));
        Assert.Contains("redirect", ex.Message);
        Assert.Empty(other.Snapshot());
    }

    [Fact]
    public async Task A_client_cannot_be_pointed_at_another_host()
    {
        var o = _h.Get<IOptions<PrScanOptions>>().Value.Ado;
        var http = AdoClient.CreateHttpClient(o);
        await Assert.ThrowsAnyAsync<AdoException>(() => http.GetAsync("http://127.0.0.1:1/other"));
    }

    [Fact]
    public async Task Idempotent_calls_retry_5xx_but_posts_do_not()
    {
        var n = 0;
        _h.Ado.Intercept = ctx =>
        {
            if (ctx.Request.Path.Value!.EndsWith("connectionData") && Interlocked.Increment(ref n) < 3) { ctx.Response.StatusCode = 503; return true; }
            return false;
        };
        Assert.Equal("bot-0001", (await _h.Get<IAdoClient>().GetSelfAsync(default)).Id);
        Assert.Equal(3, n);

        var posts = 0;
        _h.Ado.Intercept = ctx =>
        {
            if (ctx.Request.Method == "POST" && ctx.Request.Path.Value!.EndsWith("/threads")) { Interlocked.Increment(ref posts); ctx.Response.StatusCode = 500; return true; }
            return false;
        };
        var ex = await Assert.ThrowsAsync<AdoException>(() => _h.Get<IAdoClient>().CreateThreadAsync(_h.Ado.RepoId, 7, "x", null, new Dictionary<string, string>(), "active", default));
        Assert.True(ex.Transient);
        Assert.Equal(1, posts);
    }

    [Fact]
    public async Task Error_text_has_no_secret()
    {
        _h.Ado.Intercept = ctx => { ctx.Response.StatusCode = 401; return true; };
        var ex = await Assert.ThrowsAsync<AdoException>(() => _h.Get<IAdoClient>().GetSelfAsync(default));
        Assert.DoesNotContain(Harness.Pat, ex.Message);
        Assert.DoesNotContain(Harness.Pat, _h.Logs.All());
    }
}

public class DataTests : IAsyncLifetime
{
    private Harness _h = null!;
    private FakeTime _time = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
    public async ValueTask InitializeAsync() => _h = await Harness.CreateAsync(standardRepo: false, time: _time);
    public ValueTask DisposeAsync() => _h.DisposeAsync();
    private ScanStore Scans => _h.Get<ScanStore>();
    private string R => _h.Ado.RepoId;

    [Fact]
    public async Task Migrations_are_versioned_and_repeatable()
    {
        await _h.Get<Db>().MigrateAsync();
        await using var c = await _h.Get<Db>().OpenAsync();
        Assert.Equal((long)typeof(Db).Assembly.GetManifestResourceNames().Count(n => n.Contains(".Migrations.") && n.EndsWith(".sql", StringComparison.Ordinal)),
            await Sql.ScalarAsync<long>(c, "SELECT COUNT(*) FROM schema_version")); // every embedded migration, so a new one needs no edit here
        Assert.Equal("wal", (await Sql.ScalarAsync<string>(c, "PRAGMA journal_mode"))!);
    }

    [Fact]
    public async Task Same_commit_is_a_noop_except_for_rescan_and_a_new_commit_supersedes()
    {
        var a = await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "hook", false, null);
        Assert.NotNull(a.Scan);
        Assert.Null((await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "poll", false, null)).Scan);
        Assert.Null((await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "rescan", true, "me")).Scan); // queued: still a no-op
        var claimed = await Scans.ClaimNextAsync();
        Assert.Equal(a.Scan!.Id, claimed!.Id);
        await Scans.FinishAsync(claimed.Id, "succeeded", null);
        Assert.Null((await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "poll", false, null)).Scan);
        Assert.NotNull((await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "rescan", true, "me")).Scan);

        var run = await Scans.ClaimNextAsync();
        var b = await Scans.EnqueueAsync(R, 1, "c2", "refs/heads/main", "t", "hook", false, null);
        Assert.Contains(run!.Id, b.SupersededRunning);
        Assert.Equal("superseded", (await Scans.GetAsync(run.Id))!.Status);
        Assert.False(await Scans.FinishAsync(run.Id, "succeeded", null)); // a superseded scan cannot finish itself
    }

    [Fact]
    public async Task Force_push_back_to_an_older_commit_is_queued_and_supersedes_the_newer_scan()
    {
        const string main = "refs/heads/main";
        var a = (await Scans.EnqueueAsync(R, 1, "A", main, "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync(); await Scans.FinishAsync(a.Id, "succeeded", null);
        var b = (await Scans.EnqueueAsync(R, 1, "B", main, "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync(); // B is running
        var again = await Scans.EnqueueAsync(R, 1, "A", main, "t", "hook", false, null);
        Assert.NotNull(again.Scan); // not mistaken for the old finished A
        Assert.Contains(b.Id, again.SupersededRunning);
        Assert.Equal("superseded", (await Scans.GetAsync(b.Id))!.Status);
        Assert.Null((await Scans.EnqueueAsync(R, 1, "A", main, "t", "poll", false, null)).Scan); // now it is a no-op
    }

    [Fact]
    public async Task The_target_branch_is_part_of_the_scan_identity()
    {
        var a = (await Scans.EnqueueAsync(R, 1, "A", "refs/heads/main", "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync(); await Scans.FinishAsync(a.Id, "succeeded", null);
        Assert.Null((await Scans.EnqueueAsync(R, 1, "A", "refs/heads/main", "t", "poll", false, null)).Scan);
        var other = await Scans.EnqueueAsync(R, 1, "A", "refs/heads/release", "t", "poll", false, null);
        Assert.Equal("refs/heads/release", other.Scan!.TargetRef);
    }

    [Fact]
    public async Task Only_one_scan_per_pr_runs_at_a_time_and_other_prs_run_in_parallel()
    {
        await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "hook", false, null);
        await Scans.EnqueueAsync(R, 2, "c2", "refs/heads/main", "t", "hook", false, null);
        var first = await Scans.ClaimNextAsync();
        var second = await Scans.ClaimNextAsync();
        Assert.NotEqual(first!.PrId, second!.PrId);
        Assert.Null(await Scans.ClaimNextAsync());
    }

    [Fact]
    public async Task Running_scans_are_requeued_once_then_end_in_error()
    {
        await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "hook", false, null);
        var s = await Scans.ClaimNextAsync();
        Assert.Empty(await Scans.RecoverRunningAsync());
        var again = (await Scans.GetAsync(s!.Id))!;
        Assert.Equal(("queued", 2), (again.Status, again.Attempt));
        await Scans.ClaimNextAsync();
        var dead = await Scans.RecoverRunningAsync();
        Assert.Equal(s.Id, Assert.Single(dead).Id);
        Assert.Equal("error", (await Scans.GetAsync(s.Id))!.Status);
    }

    [Fact]
    public async Task Retention_removes_old_scans_but_keeps_the_newest_of_each_pr()
    {
        var old1 = (await Scans.EnqueueAsync(R, 1, "c1", "refs/heads/main", "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync(); await Scans.FinishAsync(old1.Id, "succeeded", null);
        var old2 = (await Scans.EnqueueAsync(R, 1, "c2", "refs/heads/main", "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync(); await Scans.FinishAsync(old2.Id, "succeeded", null);
        _time.Advance(TimeSpan.FromDays(200));
        var n = await _h.Get<RetentionCleanup>().RunOnceAsync(default);
        Assert.Equal(1, n);
        Assert.Null(await Scans.GetAsync(old1.Id));
        Assert.NotNull(await Scans.GetAsync(old2.Id));
    }

    [Fact]
    public async Task Findings_keep_their_last_seen_commit_through_the_store()
    {
        var scan = (await Scans.EnqueueAsync(R, 1, "A", "refs/heads/main", "t", "hook", false, null)).Scan!;
        await Scans.ClaimNextAsync();
        var row = new FindingRow(0, R, 1, "fp", "high", "bug", "a.cs", 3, "x", "t", "b", null, true, "open", scan.Id, scan.Id, null, null, null, false, null, false, null, "commit-A");
        Assert.True(await Scans.SaveResultAsync(scan.Id, "failed", "s", "failed", 1, 1, 0, [row], [], new ScanStore.ReviewRecord("mb", "ch", "full", "n", [new ScanFile("a.cs", "b1", "s1", "reviewed")])));
        var files = await Scans.FilesAsync(scan.Id);
        Assert.Equal(("b1", "s1"), (files[0].BaseBlob, files[0].SourceBlob));
        Assert.Equal(("full", "ch"), ((await Scans.GetAsync(scan.Id))!.ReviewKind, (await Scans.GetAsync(scan.Id))!.ConfigHash));
        Assert.Equal("commit-A", Assert.Single(await _h.Get<FindingStore>().ListForPrAsync(R, 1)).LastSeenCommit);
    }

    [Fact]
    public async Task Only_one_process_holds_the_worker_lock()
    {
        var a = _h.Get<WorkerLock>();
        var b = new WorkerLock(_h.Get<IOptions<PrScanOptions>>());
        Assert.True(a.TryAcquire());
        Assert.False(b.TryAcquire());
        a.Dispose();
        Assert.True(b.TryAcquire());
        b.Dispose();
    }
}

public class ProviderTests
{
    private static ProviderOptions OA(string url, int timeout = 5) => new() { Type = "OpenAI", BaseUrl = url, Model = "m", ContextTokens = 50000, RequestTimeoutSeconds = timeout };

    [Fact]
    public async Task OpenAi_handles_missing_ids_missing_usage_invalid_arguments_and_ignores_reasoning()
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (req, n) => n == 0
            ? LlmReply.Raw(new { choices = new[] { new { finish_reason = "tool_calls", message = new { role = "assistant", content = "x", reasoning_content = "SECRET THOUGHTS",
                tool_calls = new[] { new { type = "function", function = new { name = "read_file", arguments = "{not json" } } } } } } })
            : LlmReply.Text("done");
        var p = new OpenAiProvider("local", OA(llm.BaseUrl));
        var s = p.Start("sys", ReviewTools.Definitions);
        var t = await s.SendAsync("hi", default);
        Assert.Equal(LlmStop.ToolUse, t.Stop);
        var call = Assert.Single(t.ToolCalls);
        Assert.StartsWith("call_", call.Id);
        Assert.NotNull(call.Error);
        Assert.True(t.InputTokens > 0 && t.OutputTokens > 0);
        Assert.DoesNotContain("SECRET THOUGHTS", t.Text);
        var t2 = await s.SendAsync([new LlmToolResult(call.Id, call.Error!, true)], default);
        Assert.Equal(LlmStop.End, t2.Stop);
        var second = llm.Bodies[1];
        Assert.Contains(call.Id, second);
        Assert.DoesNotContain("SECRET THOUGHTS", second);
        Assert.DoesNotContain("Authorization", second);
    }

    [Fact]
    public async Task OpenAi_maps_stops_and_sends_bearer_key_when_set()
    {
        await using var llm = await FakeLlm.CreateAsync();
        var opts = OA(llm.BaseUrl); opts.ApiKey = "k-123";
        var p = new OpenAiProvider("local", opts);
        llm.Script = (_, _) => LlmReply.Text("cut", "length");
        Assert.Equal(LlmStop.MaxTokens, (await p.Start("s", []).SendAsync("x", default)).Stop);
        llm.Script = (_, _) => LlmReply.Refusal();
        Assert.Equal(LlmStop.Refusal, (await p.Start("s", []).SendAsync("x", default)).Stop);
        Assert.All(llm.Snapshot(), r => Assert.Equal("Bearer k-123", r.Auth));
        Assert.EndsWith("/v1/chat/completions", llm.Snapshot()[0].Path);
    }

    [Theory]
    [InlineData("{\"choices\":{\"a\":1}}")]
    [InlineData("{\"choices\":[{\"message\":{\"content\":\"x\",\"tool_calls\":[{\"function\":{\"name\":5}}]}}]}")]
    [InlineData("{\"choices\":[{\"finish_reason\":[1],\"message\":{\"content\":\"x\"}}]}")]
    [InlineData("not json at all SECRET-BODY")]
    public async Task OpenAi_malformed_answers_become_an_LlmException_without_echoing_the_body(string body)
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, _) => new LlmReply(200, body);
        using var p = new OpenAiProvider("local", OA(llm.BaseUrl));
        var ex = await Assert.ThrowsAsync<LlmException>(() => p.Start("s", ReviewTools.Definitions).SendAsync("x", default));
        Assert.DoesNotContain("SECRET-BODY", ex.Message);
    }

    [Fact]
    public async Task OpenAi_oversized_answers_become_an_LlmException()
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, _) => LlmReply.Text(new string('a', 9 * 1024 * 1024));
        using var p = new OpenAiProvider("local", OA(llm.BaseUrl, timeout: 30));
        var ex = await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
        Assert.Contains("too large", ex.Message);
    }

    [Fact]
    public async Task OpenAi_times_out_with_a_short_error()
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, _) => LlmReply.Delayed(LlmReply.Text("late"), 5000);
        var p = new OpenAiProvider("local", OA(llm.BaseUrl, timeout: 1));
        var ex = await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
        Assert.Contains("timed out", ex.Message);
    }

    [Fact]
    public async Task Foundry_provider_talks_to_the_messages_api_and_echoes_blocks()
    {
        await using var llm = await FakeLlm.CreateAsync();
        var n = 0;
        llm.Script = (_, _) => n++ == 0
            ? LlmReply.Raw(new { id = "m1", type = "message", role = "assistant", model = "claude-test",
                content = new object[] { new { type = "text", text = "thinking" }, new { type = "tool_use", id = "tu1", name = "list_dir", input = new { path = "" } } },
                stop_reason = "tool_use", usage = new { input_tokens = 10, output_tokens = 5, cache_read_input_tokens = 100, cache_creation_input_tokens = 20 } })
            : LlmReply.Raw(new { id = "m2", type = "message", role = "assistant", model = "claude-test",
                content = new object[] { new { type = "text", text = "done" } }, stop_reason = "refusal", usage = new { input_tokens = 1, output_tokens = 1 } });
        var p = new FoundryProvider("cloud", new ProviderOptions { Type = "Foundry", BaseUrl = llm.Url, ApiKey = "foundry-key", Resource = "res", Model = "claude-test", ContextTokens = 50000, RequestTimeoutSeconds = 5 });
        var s = p.Start("sys", ReviewTools.Definitions);
        var t = await s.SendAsync("hello", default);
        Assert.Equal(LlmStop.ToolUse, t.Stop);
        Assert.Equal(130, t.InputTokens); // cache read and creation tokens are included
        Assert.Equal("tu1", Assert.Single(t.ToolCalls).Id);
        var t2 = await s.SendAsync([new LlmToolResult("tu1", "src/", false)], default);
        Assert.Equal(LlmStop.Refusal, t2.Stop);

        Assert.Equal("foundry-key", llm.Snapshot()[0].ApiKey);
        Assert.EndsWith("/v1/messages", llm.Snapshot()[0].Path); // path the SDK calls under the configured base URL
        var first = JsonNode.Parse(llm.Bodies[0])!;
        Assert.Equal("auto", first["tool_choice"]!["type"]!.ToString());
        Assert.Null(first["thinking"]);
        Assert.Equal("high", first["output_config"]!["effort"]!.ToString());
        Assert.Equal("ephemeral", first["cache_control"]!["type"]!.ToString());
        var submit = first["tools"]!.AsArray().First(x => x!["name"]!.ToString() == "submit_review")!;
        Assert.True(submit["strict"]!.GetValue<bool>());
        Assert.False(submit["input_schema"]!["additionalProperties"]!.GetValue<bool>());
        var second = JsonNode.Parse(llm.Bodies[1])!;
        var msgs = second["messages"]!.AsArray();
        Assert.Equal(3, msgs.Count);
        Assert.Equal("tool_use", msgs[1]!["content"]![1]!["type"]!.ToString());
        Assert.Equal("tool_result", msgs[2]!["content"]![0]!["type"]!.ToString());
    }

    [Theory]
    [InlineData(429)] [InlineData(502)] [InlineData(503)] [InlineData(504)]
    public async Task OpenAi_retries_transient_statuses_and_then_succeeds(int status)
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, n) => n == 0 ? new LlmReply(status, "{}") : LlmReply.Text("ok");
        using var p = new OpenAiProvider("local", OA(llm.BaseUrl)) { RetryBaseDelay = TimeSpan.FromMilliseconds(1) };
        Assert.Equal("ok", (await p.Start("s", []).SendAsync("x", default)).Text);
        Assert.Equal(2, llm.Calls);
    }

    [Fact]
    public async Task OpenAi_gives_up_after_two_retries_and_never_retries_other_errors_or_timeouts()
    {
        await using var llm = await FakeLlm.CreateAsync();
        using var p = new OpenAiProvider("local", OA(llm.BaseUrl, timeout: 1)) { RetryBaseDelay = TimeSpan.FromMilliseconds(1) };
        llm.Script = (_, _) => new LlmReply(503, "{}");
        await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
        Assert.Equal(3, llm.Calls);

        foreach (var status in new[] { 400, 401, 404, 500 })
        {
            var before = llm.Calls;
            llm.Script = (_, _) => new LlmReply(status, "{}");
            await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
            Assert.Equal(before + 1, llm.Calls);
        }

        var t0 = llm.Calls;
        llm.Script = (_, _) => LlmReply.Delayed(LlmReply.Text("late"), 4000);
        var ex = await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
        Assert.Contains("timed out", ex.Message);
        Assert.Equal(t0 + 1, llm.Calls);
    }

    [Fact]
    public async Task OpenAi_honours_retry_after_and_retries_connection_failures()
    {
        await using var llm = await FakeLlm.CreateAsync();
        // Retry-After: 1 second is honoured (the base delay here is tiny, so a quick retry would mean it was ignored).
        llm.Script = (_, n) => n == 0 ? new LlmReply(429, "{}") : LlmReply.Text("ok");
        using var p = new OpenAiProvider("local", OA(llm.BaseUrl)) { RetryBaseDelay = TimeSpan.FromMilliseconds(1) };
        var sw = System.Diagnostics.Stopwatch.StartNew();
        llm.RetryAfterSeconds = 1;
        await p.Start("s", []).SendAsync("x", default);
        Assert.True(sw.Elapsed >= TimeSpan.FromMilliseconds(900), $"waited only {sw.Elapsed}");

        using var dead = new OpenAiProvider("local", OA("http://127.0.0.1:1/v1")) { RetryBaseDelay = TimeSpan.FromMilliseconds(1) };
        var ex = await Assert.ThrowsAsync<LlmException>(() => dead.Start("s", []).SendAsync("x", default));
        Assert.Contains("could not reach", ex.Message);
    }

    [Fact]
    public async Task Foundry_retries_transient_errors_and_sends_xhigh_effort()
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, n) => n == 0 ? new LlmReply(503, "{}")
            : LlmReply.Raw(new { id = "m", type = "message", role = "assistant", model = "m", content = new object[] { new { type = "text", text = "ok" } },
                stop_reason = "end_turn", usage = new { input_tokens = 1, output_tokens = 1 } });
        var p = new FoundryProvider("cloud", new ProviderOptions { Type = "Foundry", BaseUrl = llm.Url, ApiKey = "k", Resource = "res", Model = "m", ContextTokens = 50000, Effort = "xhigh", RequestTimeoutSeconds = 20 });
        Assert.Equal("ok", (await p.Start("s", []).SendAsync("x", default)).Text);
        Assert.Equal(2, llm.Calls);
        Assert.Equal("xhigh", JsonNode.Parse(llm.Bodies[1])!["output_config"]!["effort"]!.ToString());
    }

    [Fact]
    public async Task Foundry_timeout_is_a_short_llm_error()
    {
        await using var llm = await FakeLlm.CreateAsync();
        llm.Script = (_, _) => LlmReply.Delayed(LlmReply.Text("late"), 5000);
        var p = new FoundryProvider("cloud", new ProviderOptions { Type = "Foundry", BaseUrl = llm.Url, ApiKey = "k", Resource = "res", Model = "m", ContextTokens = 50000, RequestTimeoutSeconds = 1 });
        var ex = await Assert.ThrowsAsync<LlmException>(() => p.Start("s", []).SendAsync("x", default));
        Assert.StartsWith("model request", ex.Message);
    }

    [Fact]
    public void Registry_uses_the_repo_provider_and_never_falls_back()
    {
        var o = new PrScanOptions { DefaultProvider = "cloud" };
        o.Providers["cloud"] = new ProviderOptions { Type = "Foundry", BaseUrl = "https://x.example", ApiKey = "k", Model = "m" };
        o.Providers["local"] = OA("http://strata.internal/v1");
        var reg = new ProviderRegistry(Microsoft.Extensions.Options.Options.Create(o));
        Assert.Equal("cloud", reg.Resolve(null).Name);
        Assert.Equal("local", reg.Resolve("local").Name);
        var ex = Assert.Throws<LlmException>(() => reg.Resolve("gone"));
        Assert.Contains("not configured", ex.Message);
    }
}
