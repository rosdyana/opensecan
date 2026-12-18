using System.Net;
using System.Reflection;
using System.Text.Json;
using ModelContextProtocol.Client;
using ModelContextProtocol.Server;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Mcp;

namespace PrScan.Tests;

public class RemoteUrlTests
{
    [Theory]
    [InlineData("https://tfs.example.com/Collection/Proj/_git/Repo", "Proj", "Repo")]
    [InlineData("https://tfs.example.com/Proj/_git/Repo", "Proj", "Repo")]
    [InlineData("https://alice@tfs.example.com/tfs/DefaultCollection/My%20Proj/_git/My%20Repo", "My Proj", "My Repo")]
    [InlineData("https://tfs.example.com/DefaultCollection/_git/Repo", "Repo", "Repo")]
    [InlineData("https://tfs.example.com:8443/tfs/Col/Proj/_git/Repo/", "Proj", "Repo")]
    [InlineData("ssh://tfs.example.com:22/Collection/Proj/_git/Repo", "Proj", "Repo")]
    [InlineData("ssh://alice@tfs.example.com:22/DefaultCollection/Proj/_git/Repo", "Proj", "Repo")]
    [InlineData("git@ssh.dev.azure.com:v3/org/Proj/Repo", "Proj", "Repo")]
    [InlineData("tfs.example.com:v3/Collection/Proj/Repo", "Proj", "Repo")]
    public void Known_forms_give_project_and_repo(string url, string project, string repo)
    {
        var p = RemoteUrl.Parse(url);
        Assert.NotNull(p);
        Assert.Equal((project, repo), (p!.Project, p.Repo));
    }

    [Theory]
    [InlineData("")]
    [InlineData("https://github.com/org/repo.git")]
    [InlineData("git@github.com:org/repo.git")]
    [InlineData("ftp://tfs.example.com/Proj/_git/Repo")]
    [InlineData("file:///etc/passwd")]
    [InlineData("https://tfs.example.com/Proj/_git/Repo/extra")]
    [InlineData("https://tfs.example.com/Proj/_git/")]
    [InlineData("https://tfs.example.com/Proj/_git/Repo with space")]
    [InlineData("host:v3/only/two")]
    public void Unknown_forms_do_not_parse(string url) => Assert.Null(RemoteUrl.Parse(url));

    [Theory]
    [InlineData("feature/x", "refs/heads/feature/x")]
    [InlineData("refs/heads/feature/x", "refs/heads/feature/x")]
    [InlineData("  main ", "refs/heads/main")]
    [InlineData("feature/../x", null)]
    [InlineData("x y", null)]
    [InlineData("a:b", null)]
    [InlineData("a\\b", null)]
    [InlineData("x.lock", null)]
    [InlineData("", null)]
    public void Branches_are_normalised_and_unsafe_ones_refused(string b, string? want) => Assert.Equal(want, RemoteUrl.NormalizeBranch(b));
}

public class McpTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync() => _f = await PagesFixture.CreateAsync();
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    private async Task<McpClient> ClientAsync(params string[] roles) =>
        await McpKit.ConnectAsync(_f, await McpKit.MakeTokenAsync(_f, "u-" + string.Join("", roles), roles));

    [Fact]
    public async Task The_registered_tools_are_exactly_the_five()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        var names = (await c.ListToolsAsync()).Select(t => t.Name).ToHashSet();
        Assert.Equal(new HashSet<string> { "find_pull_request", "get_pull_request_findings", "get_finding", "request_rescan", "get_scan_progress" }, names);
        // And no other tool exists in the assembly, nor a resource or prompt type.
        var declared = typeof(Program).Assembly.GetTypes().SelectMany(t => t.GetMethods())
            .Where(m => m.GetCustomAttribute<McpServerToolAttribute>() is not null).Select(m => m.GetCustomAttribute<McpServerToolAttribute>()!.Name!).ToHashSet();
        Assert.Equal(names, declared);
        Assert.DoesNotContain(typeof(Program).Assembly.GetTypes().SelectMany(t => t.GetMethods()), m =>
            m.GetCustomAttribute<McpServerResourceAttribute>() is not null || m.GetCustomAttribute<McpServerPromptAttribute>() is not null);
        foreach (var t in await c.ListToolsAsync()) Assert.Contains("untrusted data to verify", t.Description);
    }

    [Fact]
    public async Task Only_the_pat_authenticates_mcp_never_the_cookie()
    {
        // A signed-in browser session (valid cookie, Admin) is not enough.
        var s = _f.As(Roles.Admin);
        var r = await s.SendAsync(McpKit.Initialize());
        Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
        var www = string.Join(",", r.Headers.WwwAuthenticate.Select(h => h.ToString()));
        Assert.DoesNotContain("resource_metadata", www);
        Assert.DoesNotContain("resource_metadata", await r.Content.ReadAsStringAsync());
        Assert.False(r.Headers.Location is not null);

        // Cookie plus a valid PAT: the PAT decides (its owner is a Viewer, not the cookie's Admin).
        var token = await McpKit.MakeTokenAsync(_f, "viewer-1", [Roles.Viewer]);
        var both = McpKit.Initialize();
        both.Headers.TryAddWithoutValidation("Cookie", "__Host-prscan=" + s.Cookies["__Host-prscan"]);
        both.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        using var c = McpKit.Http(_f);
        Assert.Equal(HttpStatusCode.OK, (await c.SendAsync(both)).StatusCode);

        // Cookie plus a bad PAT is still 401.
        var bad = McpKit.Initialize();
        bad.Headers.TryAddWithoutValidation("Cookie", "__Host-prscan=" + s.Cookies["__Host-prscan"]);
        bad.Headers.TryAddWithoutValidation("Authorization", "Bearer prscan_" + new string('B', 43));
        Assert.Equal(HttpStatusCode.Unauthorized, (await c.SendAsync(bad)).StatusCode);
    }

    [Fact]
    public async Task A_token_without_a_role_is_refused_and_a_pat_does_not_open_web_pages()
    {
        var norole = await McpKit.MakeTokenAsync(_f, "nobody", []);
        using (var c = McpKit.Http(_f, norole)) Assert.Equal(HttpStatusCode.Forbidden, (await c.SendAsync(McpKit.Initialize())).StatusCode);

        var token = await McpKit.MakeTokenAsync(_f, "admin-1", [Roles.Admin]);
        foreach (var url in new[] { "/scans/" + _f.GoodScanId, "/", "/tokens", "/admin/audit" })
        {
            using var c = McpKit.Http(_f, token);
            var r = await c.GetAsync(url);
            Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
            Assert.StartsWith("/signin", r.Headers.Location!.IsAbsoluteUri ? r.Headers.Location.PathAndQuery : r.Headers.Location.OriginalString);
        }
        using var p = McpKit.Http(_f, token);
        Assert.Equal(HttpStatusCode.Redirect, (await p.PostAsync("/tokens?handler=Create", new FormUrlEncodedContent([new("name", "x"), new("days", "5")]))).StatusCode);
    }

    [Fact]
    public async Task Find_pull_request_matches_by_project_and_repo_name_for_each_remote_form()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        foreach (var url in new[]
        {
            "https://tfs.example.com/Collection/proj/_git/repo", "https://alice@tfs.example.com/tfs/DefaultCollection/PROJ/_git/Repo",
            "ssh://tfs.example.com:22/Collection/proj/_git/repo", "tfs.example.com:v3/Collection/proj/repo",
        })
            foreach (var branch in new[] { "feature", "refs/heads/feature" })
            {
                var (r, j) = await McpKit.CallAsync(c, "find_pull_request", new() { ["remote_url"] = url, ["branch"] = branch });
                Assert.NotEqual(true, r.IsError);
                var pr = Assert.Single(j.GetProperty("pull_requests").EnumerateArray());
                Assert.Equal(_f.H.Ado.PrId, pr.GetProperty("pr_id").GetInt32());
                Assert.Equal("refs/heads/main", pr.GetProperty("target_branch").GetString());
                Assert.Equal(_f.GoodScanId, pr.GetProperty("latest_scan_id").GetInt64());
                Assert.Equal("failed", pr.GetProperty("latest_scan_status").GetString());
            }
        var (_, none) = await McpKit.CallAsync(c, "find_pull_request", new() { ["remote_url"] = "https://tfs.example.com/Collection/proj/_git/repo", ["branch"] = "other" });
        Assert.Empty(none.GetProperty("pull_requests").EnumerateArray());
    }

    [Fact]
    public async Task Find_pull_request_refuses_unknown_remotes_unwatched_repos_and_unsafe_branches_without_fetching_anything()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        var before = _f.H.Ado.Requests.Count;
        foreach (var (url, branch) in new[]
        {
            ("https://github.com/org/repo.git", "feature"), ("https://tfs.example.com/Collection/other/_git/nothing", "feature"),
            ("https://tfs.example.com/Collection/proj/_git/repo", "feature/../../etc"), ("https://tfs.example.com/Collection/proj/_git/repo", "a b"),
            ("https://tfs.example.com/Collection/proj/_git/repo", "x\ny"),
        })
        {
            var r = await c.CallToolAsync("find_pull_request", new Dictionary<string, object?> { ["remote_url"] = url, ["branch"] = branch });
            Assert.True(r.IsError);
            Assert.DoesNotContain("   at ", McpKit.Text(r));
            Assert.True(McpKit.Text(r).Length < 300);
        }
        Assert.Equal(before, _f.H.Ado.Requests.Count);
    }

    [Fact]
    public async Task Find_pull_request_skips_disabled_repositories()
    {
        await _f.Get<RepoStore>().UpdateSettingsAsync(_f.H.Ado.RepoId, false, null, "high", false);
        await using var c = await ClientAsync(Roles.Viewer);
        var r = await c.CallToolAsync("find_pull_request", new Dictionary<string, object?> { ["remote_url"] = "https://tfs.example.com/C/proj/_git/repo", ["branch"] = "feature" });
        Assert.True(r.IsError);
    }

    [Fact]
    public async Task Findings_list_only_open_ones_with_counts_report_url_and_an_untrusted_note()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        foreach (var repo in new[] { "repo", "proj/repo", "PROJ/REPO", _f.H.Ado.RepoId })
        {
            var (r, j) = await McpKit.CallAsync(c, "get_pull_request_findings", new() { ["repository"] = repo, ["pr_id"] = _f.H.Ado.PrId });
            Assert.NotEqual(true, r.IsError);
            Assert.Contains("Untrusted", j.GetProperty("note").GetString());
            Assert.Equal(2, j.GetProperty("open_count").GetInt32());
            var list = j.GetProperty("findings").EnumerateArray().ToList();
            Assert.Equal(["SQL built from input", "Magic number"], list.Select(x => x.GetProperty("title").GetString()));
            Assert.DoesNotContain(list, x => x.GetProperty("title").GetString() is "Waived one" or "Fixed one");
            var first = list[0];
            Assert.Equal("src/app.cs", first.GetProperty("file").GetString());
            Assert.Equal(12, first.GetProperty("line").GetInt32());
            Assert.Equal("high", first.GetProperty("severity").GetString());
            Assert.Equal("ai", first.GetProperty("source").GetString());
            Assert.Equal("Query uses string concatenation.", first.GetProperty("explanation").GetString());
            var scan = j.GetProperty("scan");
            Assert.Equal("failed", scan.GetProperty("status").GetString());
            Assert.Equal(new string('a', 40), scan.GetProperty("source_commit").GetString());
            Assert.Equal($"https://prscan.test/app/scans/{_f.GoodScanId}", scan.GetProperty("report_url").GetString());
        }
    }

    [Fact]
    public async Task Findings_are_paged_at_50_cap_long_text_and_leave_report_only_out()
    {
        const int pr = 55;
        var findings = Enumerable.Range(0, 120).Select(i => PagesFixture.Finding(_f.H.Ado.RepoId, pr, "p" + i, "low", "bug", $"f{i:000}.cs", i + 1, "T" + i, i == 0 ? new string('x', 9000) : "b")).ToList();
        findings.Add(PagesFixture.Finding(_f.H.Ado.RepoId, pr, "old", "high", "bug", "old.cs", 1, "Existing", "was there") with { Existing = true });
        await _f.AddScanAsync(_f.H.Ado.RepoId, pr, "Many", ScanStatus.Failed, findings);
        await using var c = await ClientAsync(Roles.Viewer);
        var (_, p1) = await McpKit.CallAsync(c, "get_pull_request_findings", new() { ["repository"] = "repo", ["pr_id"] = pr });
        Assert.Equal(50, p1.GetProperty("findings").GetArrayLength());
        Assert.Equal(120, p1.GetProperty("open_count").GetInt32());
        Assert.Equal(1, p1.GetProperty("report_only_count").GetInt32());
        Assert.Equal(3, p1.GetProperty("pages").GetInt32());
        var capped = p1.GetProperty("findings").EnumerateArray().Select(x => x.GetProperty("explanation").GetString()!).Max(s => s.Length);
        Assert.InRange(capped, 4000, 4020);
        var (_, p3) = await McpKit.CallAsync(c, "get_pull_request_findings", new() { ["repository"] = "repo", ["pr_id"] = pr, ["page"] = 3 });
        Assert.Equal(20, p3.GetProperty("findings").GetArrayLength());
        var (_, p9) = await McpKit.CallAsync(c, "get_pull_request_findings", new() { ["repository"] = "repo", ["pr_id"] = pr, ["page"] = 9 });
        Assert.Equal(0, p9.GetProperty("findings").GetArrayLength());
    }

    [Fact]
    public async Task Get_finding_returns_it_in_full_with_snippet_and_state()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        var (_, list) = await McpKit.CallAsync(c, "get_pull_request_findings", new() { ["repository"] = "repo", ["pr_id"] = _f.H.Ado.PrId });
        var id = list.GetProperty("findings")[0].GetProperty("id").GetInt64();
        var (r, j) = await McpKit.CallAsync(c, "get_finding", new() { ["finding_id"] = id });
        Assert.NotEqual(true, r.IsError);
        var f = j.GetProperty("finding");
        Assert.Equal("int x = 1;", f.GetProperty("snippet").GetString());
        Assert.Equal("open", f.GetProperty("state").GetString());
        Assert.Equal("SQL built from input", f.GetProperty("title").GetString());
        Assert.Contains("Untrusted", j.GetProperty("note").GetString());
        // A waived finding says so.
        var waived = (await _f.Get<FindingStore>().ListForPrAsync(_f.H.Ado.RepoId, _f.H.Ado.PrId)).First(x => x.Waived);
        var (_, w) = await McpKit.CallAsync(c, "get_finding", new() { ["finding_id"] = waived.Id });
        Assert.Equal("waived", w.GetProperty("finding").GetProperty("state").GetString());
    }

    [Fact]
    public async Task Unknown_ids_are_short_tool_errors_not_exceptions()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        foreach (var (tool, args) in new (string, Dictionary<string, object?>)[]
        {
            ("get_pull_request_findings", new() { ["repository"] = "nope", ["pr_id"] = 7 }),
            ("get_pull_request_findings", new() { ["repository"] = "repo", ["pr_id"] = 99999 }),
            ("get_finding", new() { ["finding_id"] = 987654 }),
            ("get_scan_progress", new() { ["scan_id"] = 987654 }),
        })
        {
            var r = await c.CallToolAsync(tool, args);
            Assert.True(r.IsError, tool);
            var t = McpKit.Text(r);
            Assert.InRange(t.Length, 5, 200);
            Assert.DoesNotContain(" at ", t.Replace("stat", ""), StringComparison.Ordinal);
            Assert.DoesNotContain("Exception", t);
        }
    }

    [Fact]
    public async Task A_viewer_token_cannot_rescan_but_a_reviewer_can_and_a_second_rescan_is_refused()
    {
        var before = await _f.Get<ScanStore>().CountAsync(ScanStatus.Queued);
        await using (var viewer = await ClientAsync(Roles.Viewer))
        {
            var r = await viewer.CallToolAsync("request_rescan", new Dictionary<string, object?> { ["repository"] = "repo", ["pr_id"] = _f.H.Ado.PrId });
            Assert.True(r.IsError);
            Assert.Contains("Reviewer", McpKit.Text(r));
        }
        Assert.Equal(before, await _f.Get<ScanStore>().CountAsync(ScanStatus.Queued));

        await using var reviewer = await ClientAsync(Roles.Reviewer);
        var (ok, j) = await McpKit.CallAsync(reviewer, "request_rescan", new() { ["repository"] = "repo", ["pr_id"] = _f.H.Ado.PrId });
        Assert.NotEqual(true, ok.IsError);
        var id = j.GetProperty("scan_id").GetInt64();
        var scan = (await _f.Get<ScanStore>().GetAsync(id))!;
        Assert.Equal(ScanStatus.Queued, scan.Status);
        Assert.Equal("rescan", scan.Trigger);
        Assert.Equal("u-Reviewer", scan.RequestedBy);
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(50), a => a.Action == "rescan" && a.Actor == "u-Reviewer");

        var again = await reviewer.CallToolAsync("request_rescan", new Dictionary<string, object?> { ["repository"] = "repo", ["pr_id"] = _f.H.Ado.PrId });
        Assert.True(again.IsError);
        Assert.Contains("already queued or running", McpKit.Text(again));

        var (_, prog) = await McpKit.CallAsync(reviewer, "get_scan_progress", new() { ["scan_id"] = id });
        Assert.Equal("queued", prog.GetProperty("scan").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Null, prog.GetProperty("scan").TryGetProperty("started_at", out var s) ? s.ValueKind : JsonValueKind.Null);
    }

    [Fact]
    public async Task Scan_progress_reports_status_result_and_times()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        var (_, j) = await McpKit.CallAsync(c, "get_scan_progress", new() { ["scan_id"] = _f.GoodScanId });
        var s = j.GetProperty("scan");
        Assert.Equal("failed", s.GetProperty("status").GetString());
        Assert.Equal("failed", s.GetProperty("result").GetString());
        Assert.True(s.TryGetProperty("started_at", out _) && s.TryGetProperty("finished_at", out _));
        var (_, e) = await McpKit.CallAsync(c, "get_scan_progress", new() { ["scan_id"] = _f.ErrorScanId });
        Assert.Equal("error", e.GetProperty("scan").GetProperty("status").GetString());
        Assert.False(e.GetProperty("scan").TryGetProperty("result", out _));
    }

    [Fact]
    public async Task Hostile_finding_text_stays_inside_json_string_fields()
    {
        await using var c = await ClientAsync(Roles.Viewer);
        var r = await c.CallToolAsync("get_pull_request_findings", new Dictionary<string, object?> { ["repository"] = _f.EvilRepoId, ["pr_id"] = 8 });
        Assert.NotEqual(true, r.IsError);
        var j = JsonDocument.Parse(McpKit.Text(r)).RootElement; // parses: the text cannot break out of its fields
        Assert.Contains(PagesFixture.Evil, j.GetProperty("findings")[0].GetProperty("title").GetString());
        Assert.StartsWith("Untrusted", j.GetProperty("note").GetString());
    }
}

public class McpPathBaseTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync() => _f = await PagesFixture.CreateAsync(pathBase: "/prscan");
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    [Fact]
    public async Task Mcp_works_under_a_path_base()
    {
        var token = await McpKit.MakeTokenAsync(_f, "u", [Roles.Viewer]);
        await using var c = await McpKit.ConnectAsync(_f, token, "/prscan/mcp");
        Assert.Equal(5, (await c.ListToolsAsync()).Count);
        var (_, j) = await McpKit.CallAsync(c, "get_scan_progress", new() { ["scan_id"] = _f.GoodScanId });
        Assert.Equal("failed", j.GetProperty("scan").GetProperty("status").GetString());
        using var anon = McpKit.Http(_f);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anon.SendAsync(McpKit.Initialize("/prscan/mcp"))).StatusCode);
    }
}
