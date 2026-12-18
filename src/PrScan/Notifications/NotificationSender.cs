using System.Threading.Channels;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Notifications;

/// <summary>The in-process queue a finished scan is put on. Writing never waits and never throws: a scan must not feel notifications.</summary>
public sealed class Notifier(ILogger<Notifier> log)
{
    private readonly Channel<long> _channel = Channel.CreateBounded<long>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = false });
    internal ChannelReader<long> Reader => _channel.Reader;

    public void ScanEnded(long scanId)
    {
        try { if (!_channel.Writer.TryWrite(scanId)) log.LogWarning("the notification queue is full; scan {Id} will not notify", scanId); }
        catch (Exception e) { log.LogWarning("could not queue a notification for scan {Id}: {Type}", scanId, e.GetType().Name); }
    }
}

public sealed class NotificationSender(Notifier notifier, NotifyStore store, ScanStore scans, RepoStore repos, FindingStore findings,
    IOptions<PrScanOptions> options, ILogger<NotificationSender> log)
{
    public const int Attempts = 3;
    private PrScanOptions O => options.Value;

    public async Task RunAsync(CancellationToken stoppingToken)
    {
        try
        {
            await foreach (var id in notifier.Reader.ReadAllAsync(stoppingToken))
                await SafeHandleAsync(id, stoppingToken);
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Handles everything that is queued now. The hosted loop does this continuously; tests call it.</summary>
    public async Task DrainAsync(CancellationToken ct = default)
    {
        while (notifier.Reader.TryRead(out var id)) await SafeHandleAsync(id, ct);
    }

    private async Task SafeHandleAsync(long scanId, CancellationToken ct)
    {
        try { await HandleScanAsync(scanId, ct); }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception e) { log.LogWarning("notification for scan {Id} failed: {Type}", scanId, e.GetType().Name); }
    }

    public async Task HandleScanAsync(long scanId, CancellationToken ct)
    {
        var scan = await scans.GetAsync(scanId, ct);
        if (scan is null || scan.Status is not (ScanStatus.Failed or ScanStatus.Error or ScanStatus.Succeeded)) return;
        var cfg = await store.GetAsync(scan.RepoId, ct);
        string? ev = null;
        if (scan.Status == ScanStatus.Failed && cfg.OnGateFailed) ev = NotifyEvents.GateFailed;
        else if (scan.Status == ScanStatus.Error && cfg.OnScanError) ev = NotifyEvents.ScanError;
        else if (scan.Status == ScanStatus.Succeeded && cfg.OnPassedAfterFailing
            && await scans.PreviousFinishedAsync(scan.RepoId, scan.PrId, scan.Id, ct) is { Status: ScanStatus.Failed }) ev = NotifyEvents.PassedAfterFailing;
        if (ev is null) return;
        var repo = await repos.GetAsync(scan.RepoId, ct);
        if (repo is null) return;

        var message = await BuildAsync(ev, scan, repo, ct);
        var emails = cfg.EmailList;
        if (emails.Count > 0 && await store.TryClaimAsync(scan.Id, NotifyChannels.Email, ev, ct))
            await SendWithRetryAsync(repo.Id, scan.Id, NotifyChannels.Email, () => SmtpMailer.SendAsync(O.Smtp, emails, message.Subject, message.PlainBody(), ct), ct);
        if (cfg.HasTeams && await store.TryClaimAsync(scan.Id, NotifyChannels.Teams, ev, ct))
            await SendWithRetryAsync(repo.Id, scan.Id, NotifyChannels.Teams, async () =>
            {
                var url = await store.GetTeamsUrlAsync(repo.Id, ct) ?? throw new NotifyException("the stored Teams webhook URL cannot be read; enter it again");
                await new TeamsWebhook(O.Notify).PostAsync(url, message.TeamsJson(), ct);
            }, ct);
    }

    public async Task<NotifyMessage> BuildAsync(string ev, ScanRow scan, RepoRow repo, CancellationToken ct)
    {
        Dictionary<string, int> counts = [];
        foreach (var f in await findings.ListForPrAsync(repo.Id, scan.PrId, ct))
            if (f.State == FindingState.Open && !f.Waived && !f.Existing) counts[f.Severity] = counts.GetValueOrDefault(f.Severity) + 1;
        var result = ev switch
        {
            NotifyEvents.GateFailed => "gate failed",
            NotifyEvents.ScanError => "scan error",
            NotifyEvents.PassedAfterFailing => "passed after failing",
            _ => "test",
        };
        var baseUrl = O.PublicBaseUrl.TrimEnd('/');
        var prUrl = O.Ado.CollectionUrl.Length == 0 ? ""
            : $"{O.Ado.CollectionUrl.TrimEnd('/')}/{Uri.EscapeDataString(repo.Project)}/_git/{Uri.EscapeDataString(repo.Name)}/pullrequest/{scan.PrId}";
        return new NotifyMessage(ev, $"{repo.Project}/{repo.Name}", scan.PrId, scan.Title, result, counts, $"{baseUrl}/scans/{scan.Id}", prUrl, scan.Trial);
    }

    private async Task SendWithRetryAsync(string repoId, long? scanId, string channel, Func<Task> send, CancellationToken ct)
    {
        string last = "";
        for (var attempt = 1; attempt <= Attempts; attempt++)
        {
            try
            {
                await send();
                await store.RecordAsync(repoId, scanId, channel, true, attempt == 1 ? "sent" : $"sent after {attempt} attempts", ct);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception e)
            {
                last = e is NotifyException ? e.Message : e.GetType().Name;
                log.LogWarning("{Channel} notification for repo {Repo} failed (attempt {N}): {Reason}", channel, repoId, attempt, last);
                if (attempt < Attempts) await Task.Delay(TimeSpan.FromMilliseconds(O.Notify.RetryBaseDelayMs * Math.Pow(2, attempt - 1)), ct);
            }
        }
        await store.RecordAsync(repoId, scanId, channel, false, $"failed after {Attempts} attempts: {last}", ct);
    }

    /// <summary>The "Send test" buttons. Uses the saved settings only. Returns one line per channel.</summary>
    public async Task<List<(string Channel, bool Ok, string Message)>> SendTestAsync(RepoRow repo, CancellationToken ct)
    {
        var cfg = await store.GetAsync(repo.Id, ct);
        List<(string, bool, string)> results = [];
        var msg = new NotifyMessage(NotifyEvents.Test, $"{repo.Project}/{repo.Name}", 0, "Test message from PrScan", "test", new Dictionary<string, int>(),
            O.PublicBaseUrl.TrimEnd('/') + "/", "", false);
        if (cfg.EmailList.Count > 0) results.Add(await One(NotifyChannels.Email, () => SmtpMailer.SendAsync(O.Smtp, cfg.EmailList, msg.Subject, msg.PlainBody(), ct)));
        if (cfg.HasTeams)
            results.Add(await One(NotifyChannels.Teams, async () =>
            {
                var url = await store.GetTeamsUrlAsync(repo.Id, ct) ?? throw new NotifyException("the stored Teams webhook URL cannot be read; enter it again");
                await new TeamsWebhook(O.Notify).PostAsync(url, msg.TeamsJson(), ct);
            }));
        return results;

        async Task<(string, bool, string)> One(string channel, Func<Task> send)
        {
            try { await send(); await store.RecordAsync(repo.Id, null, channel, true, "test sent", ct); return (channel, true, "test sent"); }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                var m = e is NotifyException ? e.Message : e.GetType().Name;
                await store.RecordAsync(repo.Id, null, channel, false, "test failed: " + m, ct);
                return (channel, false, m);
            }
        }
    }
}

public sealed class NotificationHost(NotificationSender sender) : BackgroundService
{
    protected override Task ExecuteAsync(CancellationToken stoppingToken) => sender.RunAsync(stoppingToken);
}
