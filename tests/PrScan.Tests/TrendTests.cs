using System.Net;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Tests;

public class TrendTests(SharedPages shared) : IClassFixture<SharedPages>
{
    private PagesFixture F => shared.F;
    private static readonly DateTimeOffset Now = new(2027, 1, 6, 12, 0, 0, TimeSpan.Zero); // Wednesday of ISO week 2027-W01

    private static string Ts(int y, int m, int d, int h = 10) => new DateTime(y, m, d, h, 0, 0, DateTimeKind.Utc).ToString("O");

    private async Task<string> NewRepoAsync(string? provider = null, bool enabled = true)
    {
        var id = Guid.NewGuid().ToString();
        var repos = F.Get<RepoStore>();
        await repos.UpsertDiscoveredAsync(id, "trendproj", "repo" + id[..4]);
        await repos.UpdateSettingsAsync(id, enabled, provider, "high", false);
        return id;
    }

    private async Task<long> ScanAsync(string repo, string status, string finished, long inTok = 0, long outTok = 0, string? provider = "local")
    {
        await using var c = await F.Get<Db>().OpenAsync();
        await Sql.ExecAsync(c,
            "INSERT INTO scans (repo_id, pr_id, source_commit, status, trigger_kind, provider, queued_at, finished_at, input_tokens, output_tokens) VALUES ($r,1,'c',$s,'test',$p,$f,$f,$i,$o)",
            [("$r", repo), ("$s", status), ("$p", provider), ("$f", finished), ("$i", inTok), ("$o", outTok)]);
        return (await Sql.ScalarAsync<long>(c, "SELECT last_insert_rowid()"))!;
    }

    private async Task FindingAsync(string repo, long firstScan, long lastScan, string severity, string state = "open", bool existing = false)
    {
        await using var c = await F.Get<Db>().OpenAsync();
        await Sql.ExecAsync(c,
            "INSERT INTO findings (repo_id, pr_id, fingerprint, severity, category, file, line, line_text, title, body, anchored, state, first_scan_id, last_scan_id, existing) " +
            "VALUES ($r,1,$fp,$sev,'bug','a.cs',1,'x','t','b',1,$st,$a,$b,$e)",
            [("$r", repo), ("$fp", Guid.NewGuid().ToString()), ("$sev", severity), ("$st", state), ("$a", firstScan), ("$b", lastScan), ("$e", existing ? 1 : 0)]);
    }

    [Fact]
    public async Task Weeks_are_iso_weeks_across_the_year_boundary()
    {
        var repo = await NewRepoAsync();
        await ScanAsync(repo, "succeeded", Ts(2026, 12, 31)); // Thursday, 2026-W53
        await ScanAsync(repo, "failed", Ts(2027, 1, 3, 23)); // Sunday, still 2026-W53
        await ScanAsync(repo, "succeeded", Ts(2027, 1, 4, 0)); // Monday, 2027-W01
        var weeks = await F.Get<TrendStore>().WeeklyAsync(repo, Now);
        Assert.Equal(12, weeks.Count);
        Assert.Equal("2027-W01", weeks[^1].Label);
        Assert.Equal("2026-W53", weeks[^2].Label);
        Assert.Equal("2026-W52", weeks[^3].Label);
        Assert.Equal(new DateOnly(2026, 12, 28), weeks[^2].Start);
        Assert.Equal((1, 1), (weeks[^2].Passed, weeks[^2].Failed));
        Assert.Equal((1, 0), (weeks[^1].Passed, weeks[^1].Failed));
        Assert.Equal(0.5, weeks[^2].PassRate);
        Assert.Null(weeks[^3].PassRate);
    }

    [Fact]
    public async Task Ask_answers_add_tokens_but_not_scans()
    {
        var repo = await NewRepoAsync();
        await ScanAsync(repo, "succeeded", Ts(2027, 1, 5), 10, 5);
        var at = DateTimeOffset.Parse(Ts(2027, 1, 6), System.Globalization.CultureInfo.InvariantCulture);
        Assert.True(await F.Get<AskStore>().TryAddAsync(repo, 1, 100, 1, "answer", "Alice", at, "local", "m", 300, 40));
        var w = (await F.Get<TrendStore>().WeeklyAsync(repo, Now))[^1];
        Assert.Equal((1, 1, 0), (w.Scans, w.Passed, w.Failed));
        Assert.Equal((310L, 45L), (w.InputTokens, w.OutputTokens));
    }

    [Fact]
    public async Task Pass_rate_leaves_out_errors_superseded_and_outdated_scans()
    {
        var repo = await NewRepoAsync();
        await ScanAsync(repo, "succeeded", Ts(2027, 1, 5));
        await ScanAsync(repo, "succeeded", Ts(2027, 1, 5));
        await ScanAsync(repo, "failed", Ts(2027, 1, 5));
        await ScanAsync(repo, "error", Ts(2027, 1, 5), 10, 5);
        await ScanAsync(repo, "superseded", Ts(2027, 1, 5), 7, 3);
        await ScanAsync(repo, "outdated", Ts(2027, 1, 5));
        await ScanAsync(repo, "succeeded", Ts(2026, 9, 1)); // older than 12 weeks
        var w = (await F.Get<TrendStore>().WeeklyAsync(repo, Now))[^1];
        Assert.Equal((3, 2, 1), (w.Scans, w.Passed, w.Failed));
        Assert.Equal(2d / 3, w.PassRate);
        Assert.Equal((17L, 8L), (w.InputTokens, w.OutputTokens)); // tokens of errored scans were still spent
        Assert.Equal(3, (await F.Get<TrendStore>().WeeklyAsync(repo, Now)).Sum(x => x.Scans));
    }

    [Fact]
    public async Task New_and_fixed_findings_land_in_the_week_they_were_seen_and_fixed()
    {
        var repo = await NewRepoAsync();
        var s1 = await ScanAsync(repo, "failed", Ts(2026, 12, 30)); // W53
        var s2 = await ScanAsync(repo, "succeeded", Ts(2027, 1, 5)); // W01
        await FindingAsync(repo, s1, s1, "high");
        await FindingAsync(repo, s1, s2, "high", "fixed"); // found in W53, fixed in W01
        await FindingAsync(repo, s1, s1, "low");
        await FindingAsync(repo, s2, s2, "critical");
        await FindingAsync(repo, s2, s2, "medium", existing: true); // an old problem the PR did not bring: not counted
        var weeks = await F.Get<TrendStore>().WeeklyAsync(repo, Now);
        var (prev, cur) = (weeks[^2], weeks[^1]);
        Assert.Equal((2, 1, 0, 0), (prev.NewBySeverity["high"], prev.NewBySeverity["low"], prev.NewBySeverity["critical"], prev.Fixed));
        Assert.Equal(3, prev.NewFindings);
        Assert.Equal((1, 0, 1), (cur.NewFindings, cur.NewBySeverity["medium"], cur.Fixed));
    }

    [Fact]
    public async Task Tokens_are_summed_per_week_and_cost_needs_a_price()
    {
        var repo = await NewRepoAsync();
        await ScanAsync(repo, "succeeded", Ts(2027, 1, 5), 1000, 200);
        await ScanAsync(repo, "failed", Ts(2027, 1, 6), 500, 100);
        var w = (await F.Get<TrendStore>().WeeklyAsync(repo, Now))[^1];
        Assert.Equal((1500L, 300L), (w.InputTokens, w.OutputTokens));
        Assert.Null(w.Cost); // the fixture's provider has no price
    }

    [Fact]
    public async Task Cost_uses_the_price_of_the_provider_each_scan_used()
    {
        await using var f = await PagesFixture.CreateAsync(extraConfig: new()
        {
            ["PrScan:Providers:local:InputPricePerMillion"] = "3",
            ["PrScan:Providers:local:OutputPricePerMillion"] = "15",
            ["PrScan:Providers:other:Type"] = "OpenAI", ["PrScan:Providers:other:BaseUrl"] = "http://127.0.0.1:1/v1", ["PrScan:Providers:other:Model"] = "m",
        });
        var id = Guid.NewGuid().ToString();
        await f.Get<RepoStore>().UpsertDiscoveredAsync(id, "p", "n");
        async Task Add(string provider, long i, long o)
        {
            await using var c = await f.Get<Db>().OpenAsync();
            await Sql.ExecAsync(c, "INSERT INTO scans (repo_id, pr_id, source_commit, status, trigger_kind, provider, queued_at, finished_at, input_tokens, output_tokens) VALUES ($r,1,'c','succeeded','t',$p,$f,$f,$i,$o)",
                [("$r", id), ("$p", provider), ("$f", Ts(2027, 1, 5)), ("$i", i), ("$o", o)]);
        }
        await Add("local", 2_000_000, 1_000_000); // 6 + 15
        var w = (await f.Get<TrendStore>().WeeklyAsync(id, Now))[^1];
        Assert.Equal(21m, w.Cost);
        Assert.False(w.CostPartial);
        await Add("other", 100, 100); // no price: the week is marked partial
        w = (await f.Get<TrendStore>().WeeklyAsync(id, Now))[^1];
        Assert.Equal(21m, w.Cost);
        Assert.True(w.CostPartial);
        var html = await (await f.As(Roles.Viewer).GetAsync($"/repos/{id}/trends")).Content.ReadAsStringAsync();
        Assert.Contains("Estimated cost", html);
    }

    [Fact]
    public async Task Page_renders_for_a_viewer_with_charts_and_tables_and_no_inline_script_or_style()
    {
        var html = await (await F.As(Roles.Viewer).GetAsync($"/repos/{F.H.Ado.RepoId}/trends")).Content.ReadAsStringAsync();
        Assert.Contains("<svg", html);
        Assert.Contains("<table", html);
        Assert.Contains("<title", html);
        Assert.Contains("Last 4 weeks compared", html);
        Assert.Contains("No provider has a price set", html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(" style=", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(" onclick=", html, StringComparison.OrdinalIgnoreCase);
        Assert.Matches("W\\d\\d", html);
    }

    [Fact]
    public async Task Overview_lists_enabled_repos_for_a_viewer_and_trend_pages_need_a_role()
    {
        var r = await F.As(Roles.Viewer).GetAsync("/trends");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var html = await r.Content.ReadAsStringAsync();
        Assert.Contains($"/repos/{F.H.Ado.RepoId}/trends", html);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(HttpStatusCode.Redirect, (await F.Anonymous().GetAsync("/trends")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await F.As("Superuser").GetAsync($"/repos/{F.H.Ado.RepoId}/trends")).StatusCode);
    }

    [Fact]
    public async Task Unknown_repo_is_404()
    {
        Assert.Equal(HttpStatusCode.NotFound, (await F.As(Roles.Viewer).GetAsync("/repos/does-not-exist/trends")).StatusCode);
    }

    [Fact]
    public async Task Disabled_repos_are_not_in_the_overview()
    {
        var repo = await NewRepoAsync(enabled: false);
        var html = await (await F.As(Roles.Viewer).GetAsync("/trends")).Content.ReadAsStringAsync();
        Assert.DoesNotContain(repo, html);
    }

    [Fact]
    public async Task Links_respect_the_iis_sub_path()
    {
        await using var f = await PagesFixture.CreateAsync(pathBase: "/prscan");
        var rid = f.H.Ado.RepoId;
        var s = f.As(Roles.Admin);
        foreach (var url in new[] { "/prscan/", "/prscan/admin/repos", "/prscan/trends" })
        {
            var html = await (await s.GetAsync(url)).Content.ReadAsStringAsync();
            Assert.Contains("href=\"/prscan/trends\"", html);
            if (url != "/prscan/") Assert.Contains($"href=\"/prscan/repos/{rid}/trends\"", html);
        }
        var page = await s.GetAsync($"/prscan/repos/{rid}/trends");
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("href=\"/prscan/trends\"", await page.Content.ReadAsStringAsync());
        var start = await (await s.GetAsync($"/prscan/?repo={rid}")).Content.ReadAsStringAsync();
        Assert.Contains($"href=\"/prscan/repos/{rid}/trends\"", start);
    }
}

public class TrendPriceSettingsTests
{
    private static PrScan.Options.PrScanOptions Good(decimal? input, decimal? output) => new()
    {
        PublicBaseUrl = "https://prscan.example/app", DataDirectory = Path.GetTempPath(), DefaultProvider = "p",
        Ado = new PrScan.Options.AdoOptions { CollectionUrl = "https://ado.example/tfs/Default", Pat = "PAT-SECRET-VALUE", HookUser = "u", HookPassword = "0123456789abcdef" },
        Providers = { ["p"] = new PrScan.Options.ProviderOptions { Type = "OpenAI", BaseUrl = "https://strata.internal/v1", Model = "m", InputPricePerMillion = input, OutputPricePerMillion = output } },
    };

    [Theory]
    [InlineData(null, null, true)]
    [InlineData(0.0, 0.0, true)]
    [InlineData(3.5, 15.0, true)]
    [InlineData(-1.0, null, false)]
    [InlineData(null, -0.01, false)]
    public void Prices_are_optional_and_not_negative(double? i, double? o, bool ok)
    {
        var r = new PrScan.Options.PrScanOptionsValidator().Validate(null, Good((decimal?)i, (decimal?)o));
        Assert.Equal(ok, r.Succeeded);
        if (!ok) Assert.Contains("PricePerMillion", r.FailureMessage);
    }

    [Fact]
    public async Task The_provider_form_saves_prices_and_rejects_bad_ones()
    {
        await using var f = await PagesFixture.CreateAsync();
        var editor = f.Get<PrScan.Setup.SettingsEditor>();
        PrScan.Setup.AiForm Form(string input, string output) => new()
        {
            DefaultProvider = "p",
            Providers = [new PrScan.Setup.ProviderForm { Name = "p", Type = "OpenAI", BaseUrl = "http://127.0.0.1:9/v1", Model = "m", InputPrice = input, OutputPrice = output }],
        };
        var bad = await editor.SaveAiAsync(Form("abc", "-2"), "tester", default);
        Assert.False(bad.Saved);
        Assert.Equal(2, bad.Errors.Count(e => e.Contains("PricePerMillion")));
        var ok = await editor.SaveAiAsync(Form("3,5", "15"), "tester", default);
        Assert.True(ok.Saved, string.Join(";", ok.Errors));
        var stored = f.Get<PrScan.Setup.SettingsStore>().Read();
        Assert.Equal("3.5", stored["PrScan:Providers:p:InputPricePerMillion"]);
        Assert.Equal("15", stored["PrScan:Providers:p:OutputPricePerMillion"]);
        var blank = await editor.SaveAiAsync(Form("", ""), "tester", default);
        Assert.True(blank.Saved);
        Assert.False(f.Get<PrScan.Setup.SettingsStore>().Read().ContainsKey("PrScan:Providers:p:InputPricePerMillion"));
    }
}
