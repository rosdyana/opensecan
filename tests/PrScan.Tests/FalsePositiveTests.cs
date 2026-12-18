using System.Net;
using System.Text.Json.Nodes;
using PrScan.Auth;
using PrScan.Data;

namespace PrScan.Tests;

public sealed class FalsePositiveTests : IAsyncLifetime
{
    private PagesFixture F = null!;
    private Harness H => F.H;
    private const string Eval = "const r = eval(input);\n";
    private const string EvalFile = "src/a.js";

    public async ValueTask InitializeAsync()
    {
        F = await PagesFixture.CreateAsync();
        H.MainSha = H.Git.Commit("base", [("src/app.cs", "class App {}\n"), ("README.md", "# readme\n")]);
        H.Git.Run("checkout", "-q", "-b", "feature");
        H.FeatureSha = H.Git.Commit("feature", [(EvalFile, Eval), ("src/keys.js", $"const k = \"{FakeSecrets.AwsKey}\";\n")]);
        H.Git.Run("checkout", "-q", "main");
        H.Ado.SourceCommit = H.FeatureSha;
        H.Ado.TargetCommit = H.MainSha;
        H.Ado.Changes["/" + EvalFile] = 20;
        H.Ado.Changes["/src/keys.js"] = 21;
        H.Ado.PrId = 50;
        H.Llm.Script = (_, _) => LlmReply.Submit("ok", []);
        await F.Get<RepoStore>().SetBuiltInAsync(H.Ado.RepoId, false, [.. BuiltInFlowTests.NewOff, "config", "size"]);
    }

    public async ValueTask DisposeAsync() => await F.DisposeAsync();

    private Task<List<FindingRow>> Rows(int pr) => F.Get<FindingStore>().ListForPrAsync(H.Ado.RepoId, pr);
    private async Task<FindingRow> EvalRow(int pr) => (await Rows(pr)).Single(r => r.RuleId == "js-eval");
    private Task<List<AuditRow>> Audit() => F.Get<AuditStore>().ListAsync(1000);

    private Task<HttpResponseMessage> Mark(Session s, ScanRow scan, FindingRow f, string reason = "test fixture, not reachable") =>
        s.PostWithTokenAsync($"/scans/{scan.Id}/false-positive", [new("findingId", f.Id.ToString()), new("reason", reason)]);

    [Fact]
    public async Task Roles_viewer_forbidden_reviewer_ok_and_a_critical_secret_is_admin_only()
    {
        var scan = await H.ScanAsync();
        var eval = await EvalRow(50);
        var secret = (await Rows(50)).Single(r => r.Source == "secrets");
        Assert.Equal("critical", secret.Severity);

        Assert.Equal(HttpStatusCode.Forbidden, (await Mark(F.As(Roles.Viewer), scan, eval)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await Mark(F.As(Roles.Reviewer), scan, secret)).StatusCode);
        Assert.False((await F.Get<FindingStore>().GetAsync(secret.Id))!.Waived);
        Assert.False((await F.Get<FindingStore>().GetAsync(eval.Id))!.Waived);
        // The form is not offered to a Viewer, and the secret's form is offered to an Admin only.
        Assert.DoesNotContain("name=\"findingId\"", await (await F.As(Roles.Viewer).GetAsync($"/scans/{scan.Id}")).Content.ReadAsStringAsync());
        Assert.Contains($"value=\"{eval.Id}\"", await (await F.As(Roles.Reviewer).GetAsync($"/scans/{scan.Id}")).Content.ReadAsStringAsync());
        Assert.DoesNotContain($"name=\"findingId\" value=\"{secret.Id}\"", await (await F.As(Roles.Reviewer).GetAsync($"/scans/{scan.Id}")).Content.ReadAsStringAsync());
        Assert.Contains($"name=\"findingId\" value=\"{secret.Id}\"", await (await F.As(Roles.Admin).GetAsync($"/scans/{scan.Id}")).Content.ReadAsStringAsync());
        Assert.DoesNotContain(await Audit(), a => a.Action == "false-positive-add");

        Assert.Equal(HttpStatusCode.Redirect, (await Mark(F.As(Roles.Reviewer), scan, eval)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await Mark(F.As(Roles.Admin), scan, secret)).StatusCode);
        Assert.True((await F.Get<FindingStore>().GetAsync(secret.Id))!.Waived);
    }

    [Fact]
    public async Task A_post_needs_an_antiforgery_token_and_a_valid_reason()
    {
        var scan = await H.ScanAsync();
        var eval = await EvalRow(50);
        var s = F.As(Roles.Reviewer);
        var form = new KeyValuePair<string, string>[] { new("findingId", eval.Id.ToString()), new("reason", "fine") };
        Assert.Equal(HttpStatusCode.BadRequest, (await s.PostAsync($"/scans/{scan.Id}/false-positive", form)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await s.PostAsync($"/scans/{scan.Id}/false-positive", [.. form, new("__RequestVerificationToken", "garbage")])).StatusCode);

        foreach (var bad in new[] { "", "   ", new string('x', 501) })
        {
            var r = await Mark(s, scan, eval, bad);
            Assert.Contains("msg=fp-reason", r.Headers.Location!.ToString());
        }
        Assert.False((await EvalRow(50)).Waived);
        Assert.Equal(0, await F.Get<FalsePositiveStore>().CountAsync(null));
        Assert.Contains("msg=fp-added", (await Mark(s, scan, eval, new string('x', 500))).Headers.Location!.ToString());
    }

    [Fact]
    public async Task Marking_waives_the_finding_sets_the_thread_to_by_design_comments_recomputes_the_gate_and_is_audited()
    {
        var scan = await H.ScanAsync();
        Assert.Equal("failed", scan.Status);
        var eval = await EvalRow(50);
        Assert.NotNull(eval.ThreadId);
        Assert.Equal("failed", H.Ado.Statuses.Last().State);

        var rev = F.AsNamed("rev@example.test", Roles.Reviewer);
        var secret = (await Rows(50)).Single(r => r.Source == "secrets");
        await Mark(F.As(Roles.Admin), scan, secret, "documentation example key"); // the secret also gates the PR
        Assert.Equal("failed", H.Ado.Statuses.Last().State);
        var r = await Mark(rev, scan, eval, "eval of a constant in a test helper");
        Assert.Contains("msg=fp-added", r.Headers.Location!.ToString());

        var row = await EvalRow(50);
        Assert.True(row.Waived);
        Assert.Equal("false positive: rev@example.test", row.WaivedBy);
        Assert.Equal("byDesign", row.ThreadStatus);
        var thread = H.Ado.Thread((int)eval.ThreadId!)!;
        Assert.Equal("byDesign", thread["status"]!.ToString());
        var last = ((JsonArray)thread["comments"]!).Last()!["content"]!.ToString();
        Assert.Contains("false positive", last, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("eval of a constant in a test helper", last);

        // Gate recomputed and republished: nothing open at high any more.
        Assert.Equal("succeeded", H.Ado.Statuses.Last().State);
        Assert.Equal("succeeded", (await F.Get<ScanStore>().GetAsync(scan.Id))!.Status);

        var stored = (await F.Get<FalsePositiveStore>().ListAsync(H.Ado.RepoId, 10, 0)).Single(x => x.RuleId == "js-eval");
        Assert.Equal(("eval of a constant in a test helper", "rev@example.test", eval.Id), (stored.Reason, stored.CreatedBy, stored.SourceFindingId));
        Assert.StartsWith("b|js-eval|src/a.js|", stored.MatchKey);
        var audit = (await Audit()).Where(a => a.Action == "false-positive-add").ToList();
        Assert.Equal(2, audit.Count);
        Assert.Contains(audit, a => a.Actor == "rev@example.test" && a.Detail.Contains($"finding: {eval.Id}"));

        var page = await (await F.As(Roles.Viewer).GetAsync($"/scans/{scan.Id}")).Content.ReadAsStringAsync();
        Assert.Contains("false positive: eval of a constant in a test helper", page);
        Assert.Contains("False positives in this scan: 2", page);
    }

    [Fact]
    public async Task The_next_scan_of_another_PR_with_the_same_code_is_waived_gets_no_thread_and_the_key_survives_a_moved_line()
    {
        var scan = await H.ScanAsync();
        var eval = await EvalRow(50);
        var secret = (await Rows(50)).Single(r => r.Source == "secrets");
        await Mark(F.As(Roles.Admin), scan, secret);
        await Mark(F.As(Roles.Reviewer), scan, eval);

        // Another PR: the same code, now on a later line.
        H.Ado.PrId = 51;
        lock (H.Ado.Threads) H.Ado.Threads.Clear();
        H.PushFeature("move", (EvalFile, "// header\n// more\n" + Eval));
        var second = await H.ScanAsync();
        var moved = await EvalRow(51);
        Assert.Equal(3, moved.Line);
        Assert.True(moved.Waived);
        Assert.Null(moved.ThreadId);
        Assert.Equal(0, H.Ado.FindingThreads().Count(t => t["comments"]![0]!["content"]!.ToString().Contains("eval", StringComparison.Ordinal)));
        Assert.Equal("succeeded", second.Status);
        Assert.Equal("succeeded", H.Ado.Statuses.Last().State);

        var page = await (await F.As(Roles.Viewer).GetAsync($"/scans/{second.Id}")).Content.ReadAsStringAsync();
        Assert.Contains("false positive: test fixture, not reachable", page);

        // A different line of code in the same file is still reported.
        H.Ado.PrId = 52;
        H.PushFeature("other", (EvalFile, "const q = eval(other);\n"));
        await H.ScanAsync();
        Assert.False((await EvalRow(52)).Waived);
    }

    [Fact]
    public async Task Removing_an_entry_restores_reporting_and_is_audited_and_only_admins_see_the_page()
    {
        var scan = await H.ScanAsync();
        await Mark(F.As(Roles.Reviewer), scan, await EvalRow(50));
        var entry = (await F.Get<FalsePositiveStore>().ListAsync(null, 10, 0)).Single();

        Assert.Equal(HttpStatusCode.Forbidden, (await F.As(Roles.Reviewer).GetAsync("/admin/false-positives")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await F.As(Roles.Reviewer).PostWithTokenAsync("/admin/false-positives?handler=Remove", [new("id", entry.Id.ToString())])).StatusCode);
        var admin = F.As(Roles.Admin);
        var list = await (await admin.GetAsync("/admin/false-positives")).Content.ReadAsStringAsync();
        Assert.Contains("test fixture, not reachable", list);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync("/admin/false-positives?handler=Remove", [new("id", entry.Id.ToString())])).StatusCode);

        var r = await admin.PostWithTokenAsync("/admin/false-positives?handler=Remove", [new("id", entry.Id.ToString())], "/admin/false-positives");
        Assert.Contains("msg=fp-removed", r.Headers.Location!.ToString());
        Assert.Equal(0, await F.Get<FalsePositiveStore>().CountAsync(null));
        Assert.Single(await Audit(), a => a.Action == "false-positive-remove");

        H.Ado.PrId = 53;
        lock (H.Ado.Threads) H.Ado.Threads.Clear();
        await H.ScanAsync();
        var again = await EvalRow(53);
        Assert.False(again.Waived);
        Assert.NotNull(again.ThreadId);
    }

    [Fact]
    public async Task Removing_an_entry_also_unwaives_a_PR_that_was_waived_by_it_but_not_the_one_marked_by_hand()
    {
        var scan = await H.ScanAsync();
        await Mark(F.As(Roles.Reviewer), scan, await EvalRow(50));
        var entry = (await F.Get<FalsePositiveStore>().ListAsync(null, 10, 0)).Single();
        H.Ado.PrId = 51;
        var auto = await H.ScanAsync();
        Assert.True((await EvalRow(51)).Waived);
        Assert.Null((await EvalRow(51)).ThreadId);
        Assert.Equal("failed", auto.Status); // only the secret gates

        Assert.Contains("msg=fp-removed", (await F.As(Roles.Admin).PostWithTokenAsync("/admin/false-positives?handler=Remove", [new("id", entry.Id.ToString())], "/admin/false-positives")).Headers.Location!.ToString());
        await H.ScanAsync(rescan: true);
        var back = await EvalRow(51);
        Assert.False(back.Waived);
        Assert.NotNull(back.ThreadId);
        // The PR where a person marked it keeps the waiver.
        H.Ado.PrId = 50;
        await H.ScanAsync(rescan: true);
        Assert.True((await EvalRow(50)).Waived);
    }

    [Fact]
    public void Keys_are_built_in_by_rule_and_AI_by_category_and_ignore_the_line_number_and_spacing()
    {
        var ai = PagesFixture.Finding("r", 1, "fp", "high", "bug", "src/x.cs", 10, "t", "b") with { LineText = "int   x = 1;" };
        Assert.Equal("a|bug|src/x.cs|int x = 1;", FalsePositiveKey.For(ai));
        Assert.Equal(FalsePositiveKey.For(ai), FalsePositiveKey.For(ai with { Line = 99, PrId = 5, Id = 7 }));
        var built = ai with { Source = "code", RuleId = "js-eval" };
        Assert.Equal("b|js-eval|src/x.cs|int x = 1;", FalsePositiveKey.For(built));
        Assert.Equal("a|bug|src/x.cs|title:t", FalsePositiveKey.For(ai with { LineText = "" }));

        var kept = FalsePositiveKey.Apply([ai with { Id = 0 }, ai with { Id = 3 }, ai with { Id = 0, File = "src/y.cs" }],
            new Dictionary<string, string> { [FalsePositiveKey.For(ai)] = "why" });
        Assert.Equal([true, false, false], kept.Select(k => k.Waived));
    }

    [Fact]
    public void A_secret_key_is_bound_to_the_secret_value_so_a_different_token_on_the_same_line_is_reported_again()
    {
        // Both lines are stored redacted and look the same; only the fingerprint (from an HMAC of the value) tells them apart.
        var marked = PagesFixture.Finding("r", 1, "fp-value-a", "high", "security", "src/cfg.js", 3, "GitHub token", "b") with
            { Source = "secrets", RuleId = "github-token", LineText = "const t = \"[REDACTED:github-token]\";" };
        var rotated = marked with { Fingerprint = "fp-value-b", PrId = 2 };
        Assert.Equal("s|fp-value-a", FalsePositiveKey.For(marked));
        Assert.NotEqual(FalsePositiveKey.For(marked), FalsePositiveKey.For(rotated));
        var after = FalsePositiveKey.Apply([rotated with { Id = 0 }, marked with { Id = 0, PrId = 3 }],
            new Dictionary<string, string> { [FalsePositiveKey.For(marked)] = "test fixture" });
        Assert.Equal([false, true], after.Select(k => k.Waived));
    }
}
