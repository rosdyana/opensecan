using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;
using PrScan.Pages.Scans;
using PrScan.Scanning;

namespace PrScan.Tests;

/// <summary>F71: trial mode.</summary>
public class TrialModeTests : IAsyncLifetime
{
    private Harness H = null!;
    public async ValueTask InitializeAsync()
    {
        H = await Harness.CreateAsync();
        await H.Get<RepoStore>().SetTrialAsync(H.Ado.RepoId, true);
    }
    public ValueTask DisposeAsync() => H.DisposeAsync();

    private int SqlLine => H.LineOf("src/app.cs", "SELECT");
    private object Sql(string title = "SQL injection", string severity = "high") => LlmReply.Finding(severity, "src/app.cs", SqlLine, title, "security");
    private async Task<AdoPullRequest> Pr() => (await H.Get<IAdoClient>().GetPullRequestAsync(H.Ado.RepoId, H.Ado.PrId, default))!;
    private string SummaryComment() => H.Ado.SummaryThreads()[0]["comments"]![0]!["content"]!.ToString();

    [Fact]
    public async Task A_failing_scan_posts_succeeded_with_the_trial_text_but_stores_failed_and_still_comments()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql("a"), Sql("b", "critical"), Sql("c", "low")]);
        var scan = await H.ScanAsync();

        Assert.Equal("failed", scan.Status);
        Assert.Equal("failed", scan.GateResult);
        Assert.True(scan.Trial);
        var last = H.Ado.Statuses.Last();
        Assert.Equal("succeeded", last.State);
        Assert.Equal("Trial: would have failed (2 findings)", last.Description);
        Assert.DoesNotContain(H.Ado.Statuses, s => s.State is "failed" or "error");
        Assert.Equal(3, H.Ado.FindingThreads().Count); // comments as usual
        var comment = SummaryComment();
        Assert.Contains("Trial mode is on", comment);
        Assert.Contains("FAILED (trial)", comment);
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task An_AI_quality_finding_counts_only_when_the_repo_opts_in_and_the_status_text_agrees(bool trial, bool optIn)
    {
        var repos = H.Get<RepoStore>();
        await repos.SetTrialAsync(H.Ado.RepoId, trial);
        await repos.UpdateSettingsAsync(H.Ado.RepoId, true, null, "medium", false);
        await repos.SetQualityGateAsync(H.Ado.RepoId, optIn);
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [LlmReply.Finding("medium", "src/app.cs", SqlLine, "Needless wrapper", "quality")]);
        Assert.Equal(optIn ? "failed" : "succeeded", (await H.ScanAsync()).Status);
        Assert.Equal("quality", Assert.Single(await H.Findings()).Category);
        var last = H.Ado.Statuses.Last();
        Assert.Equal(trial || !optIn ? "succeeded" : "failed", last.State);
        if (optIn) Assert.Contains(trial ? "would have failed (1 findings)" : "1 medium", last.Description, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_passing_scan_says_trial_passed()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql("minor", "low")]);
        var scan = await H.ScanAsync();
        Assert.Equal("succeeded", scan.Status);
        Assert.Equal(("succeeded", "Trial: passed"), (H.Ado.Statuses.Last().State, H.Ado.Statuses.Last().Description));
        Assert.Contains("Trial mode is on", SummaryComment());
    }

    [Fact]
    public async Task Scan_errors_still_post_error()
    {
        H.Llm.Script = (_, _) => LlmReply.Refusal();
        var scan = await H.ScanAsync();
        Assert.Equal("error", scan.Status);
        Assert.Equal("error", H.Ado.Statuses.Last().State);
        Assert.DoesNotContain("Trial", H.Ado.Statuses.Last().Description);
    }

    [Fact]
    public async Task A_publish_after_the_setting_changed_follows_the_value_the_scan_ran_with()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql()]);
        var scan = await H.ScanAsync();
        await H.Get<RepoStore>().SetTrialAsync(H.Ado.RepoId, false); // switched off afterwards

        var repo = (await H.Get<RepoStore>().GetAsync(H.Ado.RepoId))!;
        var stored = (await H.Get<ScanStore>().GetAsync(scan.Id))!;
        Assert.True(stored.Trial);
        await H.Get<ScanPublisher>().PublishAsync(stored, repo, (await Pr()), default);
        Assert.Equal(("succeeded", "Trial: would have failed (1 findings)"), (H.Ado.Statuses.Last().State, H.Ado.Statuses.Last().Description));

        // The other way round: a scan that ran without trial keeps posting failed after the switch is turned on.
        H.PushFeature("more", ("src/util.cs", "class Util\n{\n    public static int Three() => 3;\n}\n"));
        var second = await H.ScanAsync();
        Assert.False(second.Trial);
        Assert.Equal("failed", H.Ado.Statuses.Last().State);
        await H.Get<RepoStore>().SetTrialAsync(H.Ado.RepoId, true);
        await H.Get<ScanPublisher>().PublishAsync((await H.Get<ScanStore>().GetAsync(second.Id))!, (await H.Get<RepoStore>().GetAsync(H.Ado.RepoId))!, await Pr(), default);
        Assert.Equal("failed", H.Ado.Statuses.Last().State);
    }

    [Fact]
    public async Task The_gate_refresh_does_not_repost_every_time_and_still_follows_a_waiver()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql()]);
        await H.ScanAsync();
        var posted = H.Ado.Statuses.Count;
        var intake = H.Get<PrIntake>();
        var repo = (await H.Get<RepoStore>().GetAsync(H.Ado.RepoId))!;
        var pr = await Pr();
        await intake.HandleAsync(repo, pr, "poll", default);
        await intake.HandleAsync(repo, pr, "poll", default);
        Assert.Equal(posted, H.Ado.Statuses.Count); // the stored result (failed) and the posted one (succeeded) are not confused

        H.Ado.PersonSetsStatus((int)(await H.Findings()).Single().ThreadId!, "wontFix", "Alice");
        await intake.HandleAsync(repo, pr, "poll", default);
        Assert.Equal(posted + 1, H.Ado.Statuses.Count);
        Assert.Equal(("succeeded", "Trial: passed"), (H.Ado.Statuses.Last().State, H.Ado.Statuses.Last().Description));
        Assert.Equal("succeeded", (await H.Get<ScanStore>().LatestForPrAsync(H.Ado.RepoId, H.Ado.PrId))!.Status);
    }

    [Fact]
    public async Task Normal_mode_is_unchanged()
    {
        await H.Get<RepoStore>().SetTrialAsync(H.Ado.RepoId, false);
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql()]);
        var scan = await H.ScanAsync();
        Assert.False(scan.Trial);
        Assert.Equal("failed", H.Ado.Statuses.Last().State);
        Assert.StartsWith("PR scan failed", H.Ado.Statuses.Last().Description);
        Assert.DoesNotContain("Trial", SummaryComment());
    }

    [Fact]
    public async Task The_report_says_failed_trial_so_nobody_believes_the_PR_was_blocked()
    {
        H.Llm.Script = (_, _) => LlmReply.Submit("s", [Sql()]);
        var scan = await H.ScanAsync();
        var report = new ReportModel(H.Get<ScanStore>(), H.Get<RepoStore>(), H.Get<FindingStore>(), H.Get<IOptions<PrScanOptions>>());
        await report.OnGetAsync(scan.Id, null, null, null, null, null, default);
        Assert.Contains("Failed (trial)", report.GateReason);
        Assert.Contains("was not blocked", report.GateReason);
    }
}

public class TrialPagesTests
{
    [Fact]
    public async Task The_scan_list_and_the_report_show_failed_trial()
    {
        await using var f = await PagesFixture.CreateAsync();
        var id = await f.AddScanAsync(f.H.Ado.RepoId, 41, "Trial scan", ScanStatus.Failed, [PagesFixture.Finding(f.H.Ado.RepoId, 41, "fpt", "high", "bug", "a.cs", 1, "T", "B")]);
        var plain = await f.AddScanAsync(f.H.Ado.RepoId, 42, "Plain scan", ScanStatus.Failed, [PagesFixture.Finding(f.H.Ado.RepoId, 42, "fpt2", "high", "bug", "a.cs", 1, "T", "B")]);
        await f.Get<ScanStore>().SetTrialAsync(id, true);

        var list = (await f.As(Roles.Viewer).GetBodyAsync("/")).Body;
        Assert.Equal(1, System.Text.RegularExpressions.Regex.Count(list, @"failed \(trial\)"));
        var report = (await f.As(Roles.Viewer).GetBodyAsync($"/scans/{id}")).Body;
        Assert.Contains("failed (trial)", report);
        Assert.Contains("Trial mode", report);
        Assert.DoesNotContain("(trial)", (await f.As(Roles.Viewer).GetBodyAsync($"/scans/{plain}")).Body);
    }

    [Fact]
    public async Task Trial_mode_is_an_admin_setting_that_is_validated_and_audited()
    {
        await using var f = await PagesFixture.CreateAsync();
        var rid = f.H.Ado.RepoId;
        var form = (string trial) => new KeyValuePair<string, string>[] { new("Settings.Enabled", "true"), new("Settings.Provider", ""), new("Settings.Gate", "high"), new("Settings.ScanDrafts", "false"), new("Settings.Trial", trial) };
        var audits = async () => (await f.Get<AuditStore>().ListAsync(1000)).Where(x => x.Action == "repo-settings").ToList();

        // The page offers the checkbox, off by default.
        var page = (await f.As(Roles.Admin).GetBodyAsync($"/admin/repos/{rid}")).Body;
        Assert.Contains("Settings.Trial", page);
        Assert.False((await f.Get<RepoStore>().GetAsync(rid))!.Trial);

        // Only an admin may change it.
        foreach (var role in new[] { Roles.Viewer, Roles.Reviewer })
            Assert.Equal(HttpStatusCode.Forbidden, (await f.As(role).PostWithTokenAsync($"/admin/repos/{rid}", form("true"), tokenPage: "/")).StatusCode);
        Assert.False((await f.Get<RepoStore>().GetAsync(rid))!.Trial);

        // A value that is not a switch is refused, not read as off.
        var before = (await audits()).Count;
        var bad = await f.As(Roles.Admin).PostWithTokenAsync($"/admin/repos/{rid}", form("maybe"));
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.False((await f.Get<RepoStore>().GetAsync(rid))!.Trial);
        Assert.Equal(before, (await audits()).Count);

        var ok = await f.AsNamed("trial.admin@example.test", Roles.Admin).PostWithTokenAsync($"/admin/repos/{rid}", form("true"));
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        Assert.True((await f.Get<RepoStore>().GetAsync(rid))!.Trial);
        var row = (await audits()).First(x => x.Actor == "trial.admin@example.test");
        using var doc = JsonDocument.Parse(row.Detail);
        var change = doc.RootElement.GetProperty("changes").GetProperty("trial");
        Assert.Equal(("false", "true"), (change.GetProperty("old").GetString(), change.GetProperty("new").GetString()));

        var off = await f.AsNamed("trial.admin@example.test", Roles.Admin).PostWithTokenAsync($"/admin/repos/{rid}", form("false"));
        Assert.Equal(HttpStatusCode.Redirect, off.StatusCode);
        Assert.False((await f.Get<RepoStore>().GetAsync(rid))!.Trial);
        Assert.Equal(before + 2, (await audits()).Count);
    }
}
