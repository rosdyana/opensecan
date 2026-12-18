using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Notifications;
using PrScan.Options;
using PrScan.Setup;

namespace PrScan.Tests;

public sealed record SmtpMail(string From, List<string> To, string Data);

/// <summary>A tiny SMTP server on loopback: greeting, EHLO with AUTH, MAIL/RCPT/DATA, QUIT. No TLS.</summary>
public sealed class FakeSmtp : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;
    public List<SmtpMail> Mails { get; } = [];
    public List<string> Auths { get; } = [];
    public int Connections;
    /// <summary>The next n messages are refused with 451 (a temporary failure).</summary>
    public int FailNext;
    public bool RefuseAll;

    public static FakeSmtp Start()
    {
        var s = new FakeSmtp();
        s._listener.Start();
        _ = Task.Run(s.AcceptAsync);
        return s;
    }

    public SmtpMail[] Snapshot() { lock (Mails) return [.. Mails]; }
    public SmtpMail[] For(string marker) => [.. Snapshot().Where(m => m.Data.Contains(marker, StringComparison.Ordinal))];

    private async Task AcceptAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var c = await _listener.AcceptTcpClientAsync(_stop.Token);
                Interlocked.Increment(ref Connections);
                _ = Task.Run(() => ServeAsync(c));
            }
        }
        catch (Exception) { /* stopped */ }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using var _ = client;
        try
        {
            var stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII);
            async Task Send(string s) => await stream.WriteAsync(Encoding.ASCII.GetBytes(s + "\r\n"));
            await Send("220 fake ESMTP");
            string from = ""; List<string> to = [];
            while (await reader.ReadLineAsync() is { } line)
            {
                var u = line.ToUpperInvariant();
                if (u.StartsWith("EHLO") || u.StartsWith("HELO")) await Send("250-fake\r\n250-AUTH PLAIN\r\n250 8BITMIME");
                else if (u.StartsWith("AUTH PLAIN"))
                {
                    var arg = line.Length > 11 ? line[11..] : "";
                    if (arg.Length == 0) { await Send("334 "); arg = await reader.ReadLineAsync() ?? ""; }
                    lock (Mails) Auths.Add(Encoding.UTF8.GetString(Convert.FromBase64String(arg)).Replace('\0', '|'));
                    await Send("235 ok");
                }
                else if (u.StartsWith("MAIL FROM:")) { from = line[10..].Trim(' ', '<', '>'); to = []; await Send("250 ok"); }
                else if (u.StartsWith("RCPT TO:")) { to.Add(line[8..].Trim(' ', '<', '>')); await Send("250 ok"); }
                else if (u == "DATA")
                {
                    await Send("354 go");
                    var sb = new StringBuilder();
                    while (await reader.ReadLineAsync() is { } l && l != ".") sb.Append(l).Append('\n');
                    var refuse = RefuseAll || Interlocked.Decrement(ref FailNext) >= 0;
                    if (refuse) { await Send("451 try later"); continue; }
                    lock (Mails) Mails.Add(new SmtpMail(from, to, sb.ToString()));
                    await Send("250 queued");
                }
                else if (u.StartsWith("QUIT")) { await Send("221 bye"); return; }
                else await Send("250 ok");
            }
        }
        catch (Exception) { /* client went away */ }
    }

    public ValueTask DisposeAsync() { _stop.Cancel(); _listener.Stop(); return ValueTask.CompletedTask; }
}

public sealed class FakeWebhook : LoopbackServer
{
    public int Status = 202;
    public int FailNext;
    public string? RedirectTo;
    public static Task<FakeWebhook> CreateAsync() => new FakeWebhook().StartAsync<FakeWebhook>();

    protected override async Task HandleAsync(HttpContext ctx, string body)
    {
        if (RedirectTo is not null) { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = RedirectTo; return; }
        if (Interlocked.Decrement(ref FailNext) >= 0) { ctx.Response.StatusCode = 500; await ctx.Response.WriteAsync("boom"); return; }
        ctx.Response.StatusCode = Status;
        await ctx.Response.WriteAsync("{}");
    }
    public Req[] For(string marker) => [.. Snapshot().Where(r => r.Path.Contains(marker, StringComparison.Ordinal))];
}

public sealed class SmtpOnlyValidator : Microsoft.Extensions.Options.IValidateOptions<PrScanOptions>
{
    public Microsoft.Extensions.Options.ValidateOptionsResult Validate(string? name, PrScanOptions options)
    {
        var all = new PrScanOptionsValidator().Validate(name, options);
        var smtp = (all.Failures ?? []).Where(f => f.Contains("Smtp", StringComparison.Ordinal)).ToList();
        return smtp.Count == 0 ? Microsoft.Extensions.Options.ValidateOptionsResult.Success : Microsoft.Extensions.Options.ValidateOptionsResult.Fail(smtp);
    }
}

public sealed class NotifyFixture : IAsyncLifetime
{
    public const string Sig = "SIGsecret0123456789";
    public const string SmtpPassword = "smtp-pass-Zq81xk2m";
    public FakeSmtp Smtp = null!;
    public FakeWebhook Hook = null!;
    public PagesFixture F = null!;
    private int _n;

    public async ValueTask InitializeAsync()
    {
        Smtp = FakeSmtp.Start();
        Hook = await FakeWebhook.CreateAsync();
        F = await PagesFixture.CreateAsync(extraConfig: Config(Smtp.Port), configureServices: s =>
        {
            s.Where(d => d.ImplementationType == typeof(NotificationHost)).ToList().ForEach(d => s.Remove(d));
            s.AddSingleton<Microsoft.Extensions.Options.IValidateOptions<PrScanOptions>, SmtpOnlyValidator>(); // the fixture drops the real one (fake servers are http); the settings forms need the SMTP rules
        });
    }

    public static Dictionary<string, string?> Config(int smtpPort) => new()
    {
        ["PrScan:Smtp:Host"] = "127.0.0.1", ["PrScan:Smtp:Port"] = smtpPort.ToString(), ["PrScan:Smtp:Security"] = "None",
        ["PrScan:Smtp:From"] = "prscan@example.test",
        ["PrScan:Notify:AllowHttpLoopbackWebhook"] = "true", ["PrScan:Notify:RetryBaseDelayMs"] = "1",
    };

    public string HookUrl(string name) => $"{Hook.Url}/hook/{name}?sig={Sig}";

    /// <summary>A fresh enabled repository with a unique name, so the shared fake servers can be searched by that name.</summary>
    public async Task<(string Id, string Name)> NewRepoAsync(string? emails = "dev@example.test", bool teams = true, bool gate = true, bool error = true, bool passed = false)
    {
        var name = "r" + Interlocked.Increment(ref _n) + Guid.NewGuid().ToString("N")[..6];
        var id = Guid.NewGuid().ToString();
        await F.Get<RepoStore>().UpsertDiscoveredAsync(id, "proj", name);
        await F.Get<RepoStore>().UpdateSettingsAsync(id, true, null, "high", false);
        await F.Get<NotifyStore>().SaveAsync(id, emails is null ? [] : emails.Split(','), gate, error, passed,
            teams ? NotifyStore.TeamsChange.Replace : NotifyStore.TeamsChange.Keep, HookUrl(name));
        return (id, name);
    }

    private int _commit;
    public async Task<long> ScanAsync(string repoId, int pr, string status, string title = "Add feature", params string[] severities)
    {
        var store = F.Get<ScanStore>();
        var made = await store.EnqueueAsync(repoId, pr, (++_commit).ToString("x").PadLeft(40, 'c'), "refs/heads/main", title, "test", false, null);
        var id = made.Scan!.Id;
        Assert.Equal(id, (await store.ClaimNextAsync())!.Id);
        if (status == ScanStatus.Error) await store.FinishAsync(id, status, "boom");
        else
        {
            List<FindingRow> rows = [.. severities.Select((sev, i) => PagesFixture.Finding(repoId, pr, "fp" + id + i, sev, "security", "src/secret.cs", 3 + i, "LEAKY FINDING TITLE " + i, "LEAKY BODY") with { FirstScanId = id, LastScanId = id })];
            await store.SaveResultAsync(id, status, "s", status, 1, 1, 1, rows, [], new ScanStore.ReviewRecord(null, "cfg", "full", "n", []));
        }
        return id;
    }

    public async Task EndedAsync(long scanId)
    {
        F.Get<Notifier>().ScanEnded(scanId);
        await F.Get<NotificationSender>().DrainAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await F.DisposeAsync();
        await Hook.DisposeAsync();
        await Smtp.DisposeAsync();
    }
}

public class NotificationTests(NotifyFixture fx) : IClassFixture<NotifyFixture>
{
    private PagesFixture F => fx.F;

    [Fact]
    public async Task Gate_failed_sends_one_email_and_one_teams_card_and_a_repeat_sends_nothing_more()
    {
        var (id, name) = await fx.NewRepoAsync("a@example.test, b@example.test");
        var scan = await fx.ScanAsync(id, 31, ScanStatus.Failed, "Add feature", "high", "high", "low");
        await fx.EndedAsync(scan);
        await fx.EndedAsync(scan); // the same scan again: the queue is at-least-once, the sender is not

        var mail = Assert.Single(fx.Smtp.For("proj/" + name));
        Assert.Equal("prscan@example.test", mail.From);
        Assert.Equal(["a@example.test", "b@example.test"], mail.To);
        Assert.Contains($"Subject: [PrScan] gate failed: proj/{name} PR #31", mail.Data);
        Assert.Contains("2 high, 1 low", mail.Data);
        Assert.Contains($"https://prscan.test/app/scans/{scan}", mail.Data);
        Assert.DoesNotContain("LEAKY", mail.Data);

        var req = Assert.Single(fx.Hook.For("/hook/" + name));
        Assert.Equal("POST", req.Method);
        var card = JsonNode.Parse(req.Body)!;
        Assert.Equal("message", card["type"]!.ToString());
        var att = card["attachments"]![0]!;
        Assert.Equal("application/vnd.microsoft.card.adaptive", att["contentType"]!.ToString());
        Assert.Equal("AdaptiveCard", att["content"]!["type"]!.ToString());
        Assert.Contains("gate failed", att["content"]!["body"]![0]!["text"]!.ToString());
        Assert.Contains("2 high, 1 low", req.Body);
        Assert.Contains($"https://prscan.test/app/scans/{scan}", req.Body);
        Assert.DoesNotContain("LEAKY", req.Body);
        Assert.DoesNotContain(NotifyFixture.Sig, req.Body);

        var st = (await F.Get<NotifyStore>().ListStatusAsync()).Where(s => s.RepoId == id).ToList();
        Assert.Equal(2, st.Count);
        Assert.All(st, s => Assert.True(s.Ok));
    }

    [Fact]
    public async Task Scan_error_sends_and_the_message_carries_no_error_text()
    {
        var (id, name) = await fx.NewRepoAsync();
        await fx.EndedAsync(await fx.ScanAsync(id, 32, ScanStatus.Error));
        var mail = Assert.Single(fx.Smtp.For("proj/" + name));
        Assert.Contains("scan error", mail.Data);
        Assert.DoesNotContain("boom", mail.Data);
        Assert.Single(fx.Hook.For("/hook/" + name));
    }

    [Fact]
    public async Task Passed_after_failing_only_when_enabled_and_the_previous_result_was_a_failure()
    {
        var (on, onName) = await fx.NewRepoAsync(passed: true);
        var (off, offName) = await fx.NewRepoAsync(passed: false);
        foreach (var id in new[] { on, off })
        {
            await fx.EndedAsync(await fx.ScanAsync(id, 40, ScanStatus.Failed, "t", "high"));
            await fx.EndedAsync(await fx.ScanAsync(id, 40, ScanStatus.Succeeded));
        }
        Assert.Equal(2, fx.Smtp.For("proj/" + onName).Length); // the failure and the recovery
        Assert.Contains(fx.Smtp.For("proj/" + onName), m => m.Data.Contains("passed after failing"));
        var offMails = Assert.Single(fx.Smtp.For("proj/" + offName));
        Assert.Contains("gate failed", offMails.Data);

        // A first pass, and a pass after an error, are not "passed after failing".
        var (first, firstName) = await fx.NewRepoAsync(passed: true);
        await fx.EndedAsync(await fx.ScanAsync(first, 41, ScanStatus.Succeeded));
        await fx.EndedAsync(await fx.ScanAsync(first, 42, ScanStatus.Error));
        await fx.EndedAsync(await fx.ScanAsync(first, 42, ScanStatus.Succeeded));
        Assert.Single(fx.Smtp.For("proj/" + firstName)); // only the error one
        Assert.Contains("scan error", fx.Smtp.For("proj/" + firstName)[0].Data);
    }

    [Fact]
    public async Task Disabled_events_and_a_repo_without_channels_send_nothing()
    {
        var (id, name) = await fx.NewRepoAsync(gate: false, error: false);
        await fx.EndedAsync(await fx.ScanAsync(id, 50, ScanStatus.Failed, "t", "critical"));
        await fx.EndedAsync(await fx.ScanAsync(id, 51, ScanStatus.Error));
        var (none, noneName) = await fx.NewRepoAsync(emails: null, teams: false);
        await fx.EndedAsync(await fx.ScanAsync(none, 52, ScanStatus.Failed, "t", "critical"));
        // A superseded or outdated scan never notifies.
        Assert.Empty(fx.Smtp.For("proj/" + name));
        Assert.Empty(fx.Hook.For("/hook/" + name));
        Assert.Empty(fx.Smtp.For("proj/" + noneName));
        Assert.DoesNotContain(await F.Get<NotifyStore>().ListStatusAsync(), s => s.RepoId == id || s.RepoId == none);
    }

    [Fact]
    public async Task A_failing_webhook_is_retried_three_times_then_recorded_without_the_url()
    {
        var (id, name) = await fx.NewRepoAsync(emails: null);
        fx.Hook.Status = 500;
        var scan = await fx.ScanAsync(id, 60, ScanStatus.Failed, "t", "high");
        await fx.EndedAsync(scan);
        fx.Hook.Status = 202;
        Assert.Equal(3, fx.Hook.For("/hook/" + name).Length);
        var st = Assert.Single(await F.Get<NotifyStore>().ListStatusAsync(), s => s.RepoId == id);
        Assert.False(st.Ok);
        Assert.Contains("failed after 3 attempts", st.Message);
        Assert.Contains("HTTP 500", st.Message);
        Assert.DoesNotContain(NotifyFixture.Sig, st.Message);
        Assert.Equal(ScanStatus.Failed, (await F.Get<ScanStore>().GetAsync(scan))!.Status); // the scan is untouched

        // Health shows it, and the page never shows the URL.
        var html = await (await F.As(Roles.Admin).GetAsync("/admin/health")).Content.ReadAsStringAsync();
        Assert.Contains("HTTP 500", html);
        Assert.DoesNotContain(NotifyFixture.Sig, html);
    }

    [Fact]
    public async Task A_message_that_fails_twice_and_then_works_is_recorded_as_sent_for_both_channels()
    {
        var (id, name) = await fx.NewRepoAsync();
        fx.Smtp.FailNext = 2;
        fx.Hook.FailNext = 2;
        await fx.EndedAsync(await fx.ScanAsync(id, 61, ScanStatus.Failed, "t", "high"));
        Assert.Single(fx.Smtp.For("proj/" + name));
        Assert.Equal(3, fx.Hook.For("/hook/" + name).Length);
        var st = (await F.Get<NotifyStore>().ListStatusAsync()).Where(s => s.RepoId == id).ToList();
        Assert.All(st, s => { Assert.True(s.Ok); Assert.Contains("after 3 attempts", s.Message); });
    }

    [Fact]
    public async Task An_unreachable_smtp_server_is_recorded_and_does_not_stop_the_teams_message()
    {
        var (id, name) = await fx.NewRepoAsync();
        fx.Smtp.RefuseAll = true;
        try { await fx.EndedAsync(await fx.ScanAsync(id, 62, ScanStatus.Failed, "t", "high")); }
        finally { fx.Smtp.RefuseAll = false; }
        Assert.Empty(fx.Smtp.For("proj/" + name));
        Assert.Single(fx.Hook.For("/hook/" + name));
        var st = (await F.Get<NotifyStore>().ListStatusAsync()).Where(s => s.RepoId == id).ToDictionary(s => s.Channel);
        Assert.False(st["email"].Ok);
        Assert.Contains("451", st["email"].Message);
        Assert.True(st["teams"].Ok);
    }

    [Fact]
    public async Task A_redirect_from_the_webhook_is_not_followed()
    {
        var (id, name) = await fx.NewRepoAsync(emails: null);
        fx.Hook.RedirectTo = fx.Hook.Url + "/elsewhere/" + name;
        try { await fx.EndedAsync(await fx.ScanAsync(id, 63, ScanStatus.Failed, "t", "high")); }
        finally { fx.Hook.RedirectTo = null; }
        Assert.Empty(fx.Hook.For("/elsewhere/" + name));
        var st = Assert.Single(await F.Get<NotifyStore>().ListStatusAsync(), s => s.RepoId == id);
        Assert.Contains("redirect", st.Message);
    }

    [Fact]
    public async Task Send_test_uses_the_saved_settings_and_reports_per_channel()
    {
        var (id, name) = await fx.NewRepoAsync();
        var admin = F.As(Roles.Admin);
        var r = await admin.PostWithTokenAsync($"/admin/repos/{id}?handler=TestNotify", [new("Notify.Emails", "typed@example.test"), new("Notify.TeamsUrl", "https://typed.example/")], $"/admin/repos/{id}");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        var html = await r.Content.ReadAsStringAsync();
        Assert.Contains("Email: the test message was sent", html);
        Assert.Contains("Teams: the test message was sent", html);
        var mail = Assert.Single(fx.Smtp.For("proj/" + name));
        Assert.Equal(["dev@example.test"], mail.To); // not the typed address
        Assert.Contains("Test message", mail.Data);
        Assert.Single(fx.Hook.For("/hook/" + name));
        Assert.DoesNotContain(NotifyFixture.Sig, html);

        fx.Hook.Status = 400;
        try
        {
            var bad = await (await admin.PostWithTokenAsync($"/admin/repos/{id}?handler=TestNotify", [], $"/admin/repos/{id}")).Content.ReadAsStringAsync();
            Assert.Contains("Teams: the test failed: the webhook answered HTTP 400", bad);
        }
        finally { fx.Hook.Status = 202; }
    }

    [Fact]
    public async Task Repo_form_saves_validates_and_audits_without_the_url()
    {
        var (id, name) = await fx.NewRepoAsync(emails: null, teams: false);
        var admin = F.As(Roles.Admin);
        var page = $"/admin/repos/{id}";
        var url = fx.HookUrl(name);

        // Validation: bad address, header injection, too many, https only.
        async Task<string> Post(params (string, string)[] f)
        {
            var r = await admin.PostWithTokenAsync(page + "?handler=Notify", [.. f.Select(x => new KeyValuePair<string, string>(x.Item1, x.Item2))], page);
            return $"{(int)r.StatusCode} " + await r.Content.ReadAsStringAsync();
        }
        Assert.Contains("400", await Post(("Notify.Emails", "not-an-address")));
        Assert.StartsWith("400", await Post(("Notify.Emails", "a@example.test\nBcc: evil@example.test")));
        Assert.StartsWith("400", await Post(("Notify.Emails", string.Join(',', Enumerable.Range(0, 21).Select(i => $"u{i}@example.test")))));
        Assert.StartsWith("400", await Post(("Notify.TeamsUrl", "http://example.com/hook")));
        Assert.StartsWith("400", await Post(("Notify.TeamsUrl", "ftp://example.com/hook")));
        Assert.StartsWith("400", await Post(("Notify.TeamsUrl", "https://example.com/h"), ("Notify.ClearTeams", "true")));
        Assert.False((await F.Get<NotifyStore>().GetAsync(id)).HasTeams);

        var ok = await admin.PostWithTokenAsync(page + "?handler=Notify", [new("Notify.Emails", "A@example.test; b@example.test\nA@example.test"), new("Notify.TeamsUrl", url),
            new("Notify.OnGateFailed", "false"), new("Notify.OnScanError", "true"), new("Notify.OnScanError", "false"), new("Notify.OnPassedAfterFailing", "true"), new("Notify.OnPassedAfterFailing", "false")], page);
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        var n = await F.Get<NotifyStore>().GetAsync(id);
        Assert.Equal(["A@example.test", "b@example.test"], n.EmailList);
        Assert.True(n.HasTeams);
        Assert.False(n.OnGateFailed);
        Assert.True(n.OnScanError);
        Assert.True(n.OnPassedAfterFailing);
        Assert.Equal(url, await F.Get<NotifyStore>().GetTeamsUrlAsync(id));

        // The URL is stored encrypted and never comes back to a page; the audit says set/replaced/cleared only.
        await using (var c = await F.Get<Db>().OpenAsync())
            Assert.DoesNotContain(NotifyFixture.Sig, await Sql.ScalarAsync<string>(c, "SELECT teams_url_protected FROM repo_notify WHERE repo_id=$r", [("$r", id)]) ?? "");
        var html = await (await admin.GetAsync(page)).Content.ReadAsStringAsync();
        Assert.DoesNotContain(NotifyFixture.Sig, html);
        Assert.Contains("(set; type a new one to replace it)", html);
        Assert.Contains("Remove the stored Teams webhook URL", html);

        // Blank keeps the URL; replace and clear change it.
        await admin.PostWithTokenAsync(page + "?handler=Notify", [new("Notify.Emails", "a@example.test")], page);
        Assert.Equal(url, await F.Get<NotifyStore>().GetTeamsUrlAsync(id));
        await admin.PostWithTokenAsync(page + "?handler=Notify", [new("Notify.TeamsUrl", url + "&v=2")], page);
        Assert.Equal(url + "&v=2", await F.Get<NotifyStore>().GetTeamsUrlAsync(id));
        await admin.PostWithTokenAsync(page + "?handler=Notify", [new("Notify.ClearTeams", "true")], page);
        Assert.Null(await F.Get<NotifyStore>().GetTeamsUrlAsync(id));

        var audit = (await F.Get<AuditStore>().ListAsync(500)).Where(a => a.Action == "repo-notify" && a.Detail.Contains(id)).ToList();
        Assert.Equal(4, audit.Count);
        Assert.All(audit, a => { Assert.DoesNotContain(NotifyFixture.Sig, a.Detail); Assert.DoesNotContain("hook/", a.Detail); });
        Assert.Contains(audit, a => a.Detail.Contains("\"teams\":\"set\""));
        Assert.Contains(audit, a => a.Detail.Contains("\"teams\":\"replaced\""));
        Assert.Contains(audit, a => a.Detail.Contains("\"teams\":\"cleared\""));
    }

    [Fact]
    public async Task Only_admins_may_change_or_test_and_every_post_needs_antiforgery()
    {
        var (id, _) = await fx.NewRepoAsync();
        string[] urls = [$"/admin/repos/{id}?handler=Notify", $"/admin/repos/{id}?handler=TestNotify", "/admin/settings?handler=Smtp", "/admin/settings?handler=TestSmtp"];
        var before = (await F.Get<AuditStore>().ListAsync(500)).Count;
        var mails = fx.Smtp.Snapshot().Length;
        foreach (var url in urls)
        {
            Assert.Equal(HttpStatusCode.Redirect, (await F.Anonymous().PostAsync(url, [])).StatusCode);
            foreach (var role in new[] { Roles.Viewer, Roles.Reviewer })
            {
                Assert.Equal(HttpStatusCode.Forbidden, (await F.As(role).PostAsync(url, [])).StatusCode);
                Assert.Equal(HttpStatusCode.Forbidden, (await F.As(role).PostWithTokenAsync(url, [new("Notify.Emails", "x@example.test"), new("Smtp.Host", "evil.example")], "/")).StatusCode);
            }
            Assert.Equal(HttpStatusCode.BadRequest, (await F.As(Roles.Admin).PostAsync(url, [])).StatusCode);
            Assert.Equal(HttpStatusCode.BadRequest, (await F.As(Roles.Admin).PostAsync(url, [new("__RequestVerificationToken", "garbage")])).StatusCode);
        }
        Assert.Equal(before, (await F.Get<AuditStore>().ListAsync(500)).Count);
        Assert.Equal(mails, fx.Smtp.Snapshot().Length);
        Assert.Equal(["dev@example.test"], (await F.Get<NotifyStore>().GetAsync(id)).EmailList);
        foreach (var url in new[] { $"/admin/repos/{id}", "/admin/settings", "/admin/health" })
            Assert.Equal(HttpStatusCode.Forbidden, (await F.As(Roles.Reviewer).GetAsync(url)).StatusCode);
    }

    [Fact]
    public async Task Smtp_settings_keep_the_password_only_for_the_same_host_and_user_and_never_show_it()
    {
        var admin = F.As(Roles.Admin);
        KeyValuePair<string, string>[] Form(string host, string user, string pass, string? testTo = null) =>
        [
            new("Smtp.Host", host), new("Smtp.Port", fx.Smtp.Port.ToString()), new("Smtp.Security", "None"), new("Smtp.User", user), new("Smtp.Password", pass),
            new("Smtp.From", "prscan@example.test"), new("Smtp.TestTo", testTo ?? ""),
        ];
        var save = await admin.PostWithTokenAsync("/admin/settings?handler=Smtp", Form("127.0.0.1", "mailer", NotifyFixture.SmtpPassword), "/admin/settings");
        Assert.Equal(HttpStatusCode.OK, save.StatusCode);
        Assert.Equal(1, F.Restarter.Count > 0 ? 1 : 0);
        var stored = F.Get<SettingsStore>().Read();
        Assert.Equal(NotifyFixture.SmtpPassword, stored["PrScan:Smtp:Password"]);
        var html = await save.Content.ReadAsStringAsync();
        Assert.DoesNotContain(NotifyFixture.SmtpPassword, html);
        Assert.DoesNotContain(NotifyFixture.SmtpPassword, await (await admin.GetAsync("/admin/settings")).Content.ReadAsStringAsync());

        // Blank keeps it for the same host and user, and the test mail authenticates with it.
        var test = await admin.PostWithTokenAsync("/admin/settings?handler=TestSmtp", Form("127.0.0.1", "mailer", "", "me@example.test"), "/admin/settings");
        var testHtml = await test.Content.ReadAsStringAsync();
        Assert.Contains("The test email was sent to me@example.test", testHtml);
        Assert.Contains("|mailer|" + NotifyFixture.SmtpPassword, fx.Smtp.Auths);
        Assert.DoesNotContain(NotifyFixture.SmtpPassword, testHtml);
        Assert.Contains(fx.Smtp.Snapshot(), m => m.To.SequenceEqual(["me@example.test"]));

        // A different host or user never gets the stored password: the form asks for it again, and nothing is sent.
        var auths = fx.Smtp.Auths.Count;
        var other = await (await admin.PostWithTokenAsync("/admin/settings?handler=TestSmtp", Form("localhost", "mailer", "", "me@example.test"), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("Type the password again", other);
        Assert.Equal(auths, fx.Smtp.Auths.Count);
        var changedUser = await (await admin.PostWithTokenAsync("/admin/settings?handler=Smtp", Form("127.0.0.1", "someone-else", ""), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("type the password again", changedUser);
        Assert.Equal("mailer", F.Get<SettingsStore>().Read()["PrScan:Smtp:User"]);

        // Security None to a server that is not on this machine needs the explicit switch.
        var none = await (await admin.PostWithTokenAsync("/admin/settings?handler=Smtp", Form("smtp.example.com", "", ""), "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("only allowed for localhost", none);
        var badFrom = await (await admin.PostWithTokenAsync("/admin/settings?handler=Smtp", [.. Form("127.0.0.1", "", "").Where(x => x.Key != "Smtp.From"), new("Smtp.From", "nope")], "/admin/settings")).Content.ReadAsStringAsync();
        Assert.Contains("From must be an email address", badFrom);

        // Neither the audit log nor the audit page holds the password.
        var audit = await F.Get<AuditStore>().ListAsync(500);
        Assert.DoesNotContain(audit, a => a.Detail.Contains(NotifyFixture.SmtpPassword));
        Assert.DoesNotContain(NotifyFixture.SmtpPassword, await (await admin.GetAsync("/admin/audit")).Content.ReadAsStringAsync());
    }

    [Fact]
    public void Webhook_urls_are_https_and_http_only_for_loopback_with_the_test_option()
    {
        var prod = new NotifyOptions();
        var test = new NotifyOptions { AllowHttpLoopbackWebhook = true };
        Assert.True(Addresses.IsValidWebhook("https://prod.example.com/workflows/abc?sig=x", prod));
        Assert.False(Addresses.IsValidWebhook("http://127.0.0.1:5000/x", prod));
        Assert.True(Addresses.IsValidWebhook("http://127.0.0.1:5000/x", test));
        Assert.False(Addresses.IsValidWebhook("http://example.com/x", test));
        Assert.False(Addresses.IsValidWebhook("https://user:pw@example.com/x", prod));
        Assert.False(Addresses.IsValidWebhook("javascript:alert(1)", test));
        Assert.False(Addresses.IsValidWebhook("", test));
    }

    [Fact]
    public void Recipients_are_validated_and_limited_to_twenty()
    {
        var (ok, errors) = Addresses.Parse("a@example.test, B@example.test;c@example.test\r\na@example.test");
        Assert.Empty(errors);
        Assert.Equal(["a@example.test", "B@example.test", "c@example.test"], ok);
        Assert.NotEmpty(Addresses.Parse("Name <a@example.test>").Errors);
        Assert.NotEmpty(Addresses.Parse("a@example.test\nBcc: x@example.test").Errors);
        Assert.NotEmpty(Addresses.Parse("a b@example.test").Errors);
        Assert.NotEmpty(Addresses.Parse("a@@example.test").Errors);
        Assert.Empty(Addresses.Parse(string.Join(',', Enumerable.Range(0, 20).Select(i => $"u{i}@example.test"))).Errors);
        Assert.NotEmpty(Addresses.Parse(string.Join(',', Enumerable.Range(0, 21).Select(i => $"u{i}@example.test"))).Errors);
    }

    [Fact]
    public void The_payload_escapes_the_pr_title_and_holds_no_finding_text()
    {
        var evil = "<script>alert(1)</script> [click me](http://evil.example/x) ![i](http://evil.example/i.png) @everyone #123\r\nBcc: x@example.test";
        var m = new NotifyMessage(NotifyEvents.GateFailed, "proj/repo", 5, evil, "gate failed", new Dictionary<string, int> { ["high"] = 2 }, "https://prscan.test/app/scans/9", "https://tfs.test/p/_git/r/pullrequest/5", false);
        var json = m.TeamsJson();
        var text = JsonNode.Parse(json)!["attachments"]![0]!["content"]!["body"]![1]!["facts"]![1]!["value"]!.ToString();
        Assert.DoesNotContain("<script>", text);
        Assert.DoesNotContain("](http", text);
        Assert.DoesNotContain("![", text);
        Assert.DoesNotContain("@everyone", text);
        Assert.DoesNotContain("#123", text);
        Assert.DoesNotContain("\n", text);
        Assert.DoesNotContain("<script>", json);
        Assert.DoesNotContain("evil.example/i.png)", json);
        Assert.DoesNotContain('\n', m.Subject);
        Assert.DoesNotContain("<script>", m.Subject);
        Assert.DoesNotContain("\nBcc:", m.PlainBody());
        var long200 = new NotifyMessage(NotifyEvents.GateFailed, "p/r", 1, new string('x', 5000), "gate failed", new Dictionary<string, int>(), "u", "", false).TeamsJson();
        Assert.True(long200.Length < 4000);
    }

    [Fact]
    public void Smtp_options_are_validated()
    {
        var v = new PrScanOptionsValidator();
        PrScanOptions Make(Action<SmtpOptions> a)
        {
            var o = new PrScanOptions { PublicBaseUrl = "https://p.example", DataDirectory = Path.GetTempPath() };
            a(o.Smtp);
            return o;
        }
        string[] Fails(Action<SmtpOptions> a) => [.. (v.Validate(null, Make(a)).Failures ?? []).Where(f => f.Contains("Smtp"))];
        Assert.Empty(Fails(_ => { }));
        Assert.Empty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; }));
        Assert.Empty(Fails(s => { s.Host = "127.0.0.1"; s.From = "a@example.test"; s.Security = "None"; }));
        Assert.NotEmpty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; s.Security = "None"; }));
        Assert.Empty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; s.Security = "None"; s.AllowInsecureNone = true; }));
        Assert.NotEmpty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; s.Security = "Maybe"; }));
        Assert.NotEmpty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; s.Port = 0; }));
        Assert.NotEmpty(Fails(s => { s.Host = "smtp.example.com"; s.From = "a@example.test"; s.User = "u"; }));
        Assert.NotEmpty(Fails(s => { s.Host = "smtp.example.com"; s.From = "not an address"; }));
    }
}

public class NotificationFlowTests : IAsyncLifetime
{
    private Harness H = null!;
    private FakeSmtp _smtp = null!;
    private FakeWebhook _hook = null!;

    public async ValueTask InitializeAsync()
    {
        _smtp = FakeSmtp.Start();
        _hook = await FakeWebhook.CreateAsync();
        H = await Harness.CreateAsync(NotifyFixture.Config(_smtp.Port), configure: s => s.AddSingleton<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider()));
    }

    public async ValueTask DisposeAsync()
    {
        await H.DisposeAsync();
        await _hook.DisposeAsync();
        await _smtp.DisposeAsync();
    }

    private async Task SetupAsync(string url) =>
        await H.Get<NotifyStore>().SaveAsync(H.Ado.RepoId, ["dev@example.test"], true, true, false, NotifyStore.TeamsChange.Replace, url);

    [Fact]
    public async Task A_finished_scan_notifies_through_the_queue_and_the_scan_is_not_held_up()
    {
        await SetupAsync($"{_hook.Url}/hook/flow?sig={NotifyFixture.Sig}");
        H.Llm.Script = (_, _) => LlmReply.Submit("One problem.", [LlmReply.Finding("high", "src/app.cs", H.LineOf("src/app.cs", "SELECT"), "SQL injection", "security")]);
        var scan = await H.ScanAsync();
        Assert.Equal("failed", scan.Status);
        Assert.Equal("failed", H.Ado.Statuses.Last().State);
        Assert.Empty(_smtp.Snapshot()); // nothing is sent until the sender runs: the scan only queued it
        await H.Get<NotificationSender>().DrainAsync();
        var mail = Assert.Single(_smtp.Snapshot());
        Assert.Contains("gate failed", mail.Data);
        Assert.Contains("1 high", mail.Data);
        Assert.DoesNotContain("SQL injection", mail.Data);
        var req = Assert.Single(_hook.Snapshot());
        Assert.DoesNotContain("SQL injection", req.Body);
    }

    [Fact]
    public async Task Notification_errors_never_fail_a_scan_and_no_secret_reaches_the_logs()
    {
        _smtp.RefuseAll = true;
        _hook.Status = 503;
        await SetupAsync($"{_hook.Url}/hook/flow?sig={NotifyFixture.Sig}");
        H.Llm.Script = (_, _) => LlmReply.Submit("One problem.", [LlmReply.Finding("high", "src/app.cs", H.LineOf("src/app.cs", "SELECT"), "SQL injection", "security")]);
        var scan = await H.ScanAsync();
        Assert.Equal("failed", scan.Status);
        Assert.True(scan.Published);
        await H.Get<NotificationSender>().DrainAsync();
        Assert.Equal(ScanStatus.Failed, (await H.Get<ScanStore>().GetAsync(scan.Id))!.Status);
        var st = (await H.Get<NotifyStore>().ListStatusAsync()).ToDictionary(s => s.Channel);
        Assert.False(st["email"].Ok);
        Assert.False(st["teams"].Ok);
        var logs = H.Logs.All();
        Assert.DoesNotContain(NotifyFixture.Sig, logs);
        Assert.DoesNotContain("/hook/flow", logs);
        Assert.Contains("notification", logs); // the failure was logged, without the secret
    }

    [Fact]
    public async Task A_full_or_broken_queue_cannot_throw_into_the_scan()
    {
        var n = H.Get<Notifier>();
        for (var i = 0; i < 1500; i++) n.ScanEnded(i); // more than the queue holds: extra ones are dropped, never thrown
        await H.Get<NotificationSender>().DrainAsync(); // unknown scan ids are ignored
        Assert.Empty(_smtp.Snapshot());
    }
}
