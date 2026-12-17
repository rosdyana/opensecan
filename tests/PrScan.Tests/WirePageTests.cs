using System.Net;
using System.Text.Json;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Dependencies;
using PrScan.Scanners;

namespace PrScan.Tests;

public class WirePageTests
{
    private static KeyValuePair<string, string>[] Form(string gate = "high", params (string K, string V)[] more) =>
        [new("Settings.Enabled", "true"), new("Settings.Provider", ""), new("Settings.Gate", gate), new("Settings.ScanDrafts", "false"), .. more.Select(m => new KeyValuePair<string, string>(m.K, m.V))];

    [Fact]
    public async Task Settings_page_shows_every_registered_scanner_and_saves_the_new_fields_with_audit_by_role()
    {
        await using var f = await PagesFixture.CreateAsync();
        var rid = f.H.Ado.RepoId;
        var ids = f.Get<IEnumerable<IScanner>>().Select(s => s.Id).ToList();
        var page = (await f.As(Roles.Admin).GetBodyAsync($"/admin/repos/{rid}")).Body;
        foreach (var id in ids) Assert.Contains($"name=\"Settings.Scanners[{id}]\"", page, StringComparison.Ordinal);
        Assert.Contains("Settings.QualityGate", page, StringComparison.Ordinal);
        Assert.Contains("Settings.AiReview", page, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", page, StringComparison.OrdinalIgnoreCase);

        // Reviewer and Viewer cannot save
        foreach (var role in new[] { Roles.Viewer, Roles.Reviewer })
            Assert.Equal(HttpStatusCode.Forbidden, (await f.As(role).PostWithTokenAsync($"/admin/repos/{rid}", Form())).StatusCode);

        var admin = f.AsNamed("admin.wire@example.test", Roles.Admin);
        var r = await admin.PostWithTokenAsync($"/admin/repos/{rid}", Form("high",
            ("Settings.AiReview", "false"), ("Settings.QualityGate", "true"), ("Settings.QualityGate", "false"), ("Settings.Scanners[quality]", "false"),
            // what a browser sends for a ticked box: its value, then the hidden "false"
            ("Settings.Scanners[secrets]", "true"), ("Settings.Scanners[secrets]", "false")));
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        var repo = (await f.Get<RepoStore>().GetAsync(rid))!;
        Assert.True(repo.BuiltInOnly);
        Assert.True(repo.QualityGate);
        Assert.Contains("quality", repo.DisabledScannerSet);
        Assert.DoesNotContain("secrets", repo.DisabledScannerSet);

        var row = (await f.Get<AuditStore>().ListAsync()).First(x => x.Action == "repo-settings" && x.Actor == "admin.wire@example.test");
        var changes = JsonDocument.Parse(row.Detail).RootElement.GetProperty("changes");
        Assert.Equal("true", changes.GetProperty("aiReview").GetProperty("old").GetString());
        Assert.Equal("false", changes.GetProperty("aiReview").GetProperty("new").GetString());
        Assert.Equal("false", changes.GetProperty("qualityGate").GetProperty("old").GetString());
        Assert.Equal("true", changes.GetProperty("qualityGate").GetProperty("new").GetString());
        // the test harness starts with every scanner switched off
        Assert.Equal("false", changes.GetProperty("scanner:secrets").GetProperty("old").GetString());
        Assert.Equal("true", changes.GetProperty("scanner:secrets").GetProperty("new").GetString());
        Assert.False(changes.TryGetProperty("scanner:quality", out _));

        var list = (await admin.GetBodyAsync("/admin/repos")).Body;
        Assert.Contains("built-in only", list, StringComparison.Ordinal);
        // fields that are not posted keep their value
        await admin.PostWithTokenAsync($"/admin/repos/{rid}", Form());
        Assert.True((await f.Get<RepoStore>().GetAsync(rid))!.BuiltInOnly);
    }

    [Fact]
    public async Task An_unknown_scanner_id_is_refused_and_not_audited()
    {
        await using var f = await PagesFixture.CreateAsync();
        var rid = f.H.Ado.RepoId;
        var before = (await f.Get<AuditStore>().ListAsync()).Count(x => x.Action == "repo-settings");
        var r = await f.As(Roles.Admin).PostWithTokenAsync($"/admin/repos/{rid}", Form("high", ("Settings.Scanners[nope]", "false")));
        Assert.Equal(HttpStatusCode.BadRequest, r.StatusCode);
        Assert.Equal(before, (await f.Get<AuditStore>().ListAsync()).Count(x => x.Action == "repo-settings"));
        Assert.DoesNotContain("nope", (await f.Get<RepoStore>().GetAsync(rid))!.DisabledScanners, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Report_separates_built_in_and_ai_findings_lists_report_only_and_never_counts_it_as_open()
    {
        await using var f = await PagesFixture.CreateAsync();
        var rid = f.H.Ado.RepoId;
        FindingRow F(string fp, string sev, string src, string rule, bool existing = false, string cat = "security") =>
            PagesFixture.Finding(rid, 70, fp, sev, cat, "src/x.cs", 3, "T " + fp, "Body " + fp) with { Source = src, RuleId = rule, Existing = existing };
        var id = await f.AddScanAsync(rid, 70, "Wired", ScanStatus.Succeeded,
        [
            F("b1", "medium", "code", "cs-weak-crypto"), F("a1", "low", "ai", ""), F("e1", "critical", "dependencies", "vulnerable-dependency", existing: true),
            F("q1", "low", "quality", "js.console-log", cat: "quality"),
        ]);
        await f.Get<ScanStore>().SetWarningsAsync(id, ["Dependencies were NOT checked: the npm vulnerability database is missing"]);
        await f.Get<ScanStore>().SetChecksAsync(id, "secrets, dependencies, AI review");
        var s = f.As(Roles.Viewer);
        var body = (await s.GetBodyAsync($"/scans/{id}")).Body;
        Assert.Contains("Report only (1)", body, StringComparison.Ordinal);
        Assert.Contains("Built-in checks (2)", body, StringComparison.Ordinal);
        Assert.Contains("AI review (1)", body, StringComparison.Ordinal);
        Assert.Contains("Open (3)", body, StringComparison.Ordinal);
        Assert.Contains("rule cs-weak-crypto", body, StringComparison.Ordinal);
        Assert.Contains("Dependencies were NOT checked: the npm vulnerability database is missing", body, StringComparison.Ordinal);
        Assert.Contains("Checks that ran: secrets, dependencies, AI review", body, StringComparison.Ordinal);
        Assert.Contains("Quality findings do not fail a PR", body, StringComparison.Ordinal);
        Assert.Contains("1 existing problem(s) are report-only", body, StringComparison.Ordinal);

        var ai = (await s.GetBodyAsync($"/scans/{id}?source=ai")).Body;
        Assert.Contains("T a1", ai, StringComparison.Ordinal);
        Assert.DoesNotContain("T b1", ai, StringComparison.Ordinal);
        Assert.DoesNotContain("T e1", ai, StringComparison.Ordinal);
        var only = (await s.GetBodyAsync($"/scans/{id}?show=report-only")).Body;
        Assert.Contains("T e1", only, StringComparison.Ordinal);
        Assert.DoesNotContain("T b1", only, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", body, StringComparison.OrdinalIgnoreCase);

        // the scan list counts open findings without the existing critical one
        var counts = await new WebQueries(f.Get<Db>()).OpenCountsAsync([id]);
        Assert.False(counts[id].ContainsKey("critical"));
        Assert.Equal(3, counts[id].Values.Sum());
    }

    [Fact]
    public async Task Health_lists_one_item_per_ecosystem_and_says_switched_off()
    {
        await using var f = await PagesFixture.CreateAsync();
        var body = (await f.As(Roles.Admin).GetBodyAsync("/admin/health")).Body;
        foreach (var eco in new[] { "npm", "NuGet", "PyPI", "Maven", "Go" })
            Assert.Contains($"Vulnerability database {eco}", body, StringComparison.Ordinal);
        Assert.Contains("Switched off", body, StringComparison.Ordinal);
        Assert.Contains("Update vulnerability databases now", body, StringComparison.Ordinal);

        // switched off: the button refuses, so nothing would be downloaded
        var r = await f.As(Roles.Admin).PostWithTokenAsync("/admin/health?handler=Update", tokenPage: "/admin/health");
        Assert.Contains("msg=osv-off", r.Headers.Location!.OriginalString, StringComparison.Ordinal);
        Assert.DoesNotContain(await f.Get<AuditStore>().ListAsync(), x => x.Action == "osv-update");
    }

    [Fact]
    public async Task Health_update_button_starts_the_update_in_the_background_with_an_audit_entry_and_age_is_shown()
    {
        var folder = OsvFixtures.Temp();
        OsvFixtures.MakeZip(Path.Combine(folder, "NuGet", "all.zip"), OsvFixtures.Texts(("a.json", OsvFixtures.Record("X-1", "NuGet", "pkg"))));
        await using var f = await PagesFixture.CreateAsync(extraConfig: new() { ["PrScan:Osv:LocalFolder"] = folder, ["PrScan:Osv:Ecosystems:0"] = "NuGet" });
        var admin = f.AsNamed("admin.osv@example.test", Roles.Admin);
        var before = (await admin.GetBodyAsync("/admin/health")).Body;
        Assert.Contains("missing", before, StringComparison.Ordinal);

        var r = await admin.PostWithTokenAsync("/admin/health?handler=Update", tokenPage: "/admin/health");
        Assert.Contains("msg=osv-started", r.Headers.Location!.OriginalString, StringComparison.Ordinal);
        await f.Get<OsvUpdateTrigger>().Current!;
        Assert.True(f.Get<OsvDatabase>().GetStatus("NuGet").Present);
        Assert.Contains(await f.Get<AuditStore>().ListAsync(), x => x.Action == "osv-update" && x.Actor == "admin.osv@example.test");
        var after = (await admin.GetBodyAsync("/admin/health")).Body;
        Assert.Contains("1 advisories, 0 day(s) old", after, StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Forbidden, (await f.As(Roles.Reviewer).PostWithTokenAsync("/admin/health?handler=Update")).StatusCode);
    }
}
