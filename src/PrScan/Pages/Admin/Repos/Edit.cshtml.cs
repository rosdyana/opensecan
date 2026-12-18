using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Notifications;
using PrScan.Options;
using PrScan.Scanners;
using PrScan.Scanning;

namespace PrScan.Pages.Admin.Repos;

/// <summary>
/// The editable settings of a repository. To add a setting: a property here, a line in <see cref="From"/>,
/// a line in <see cref="Diff"/>, a validation rule in Validate if needed, and a control in Edit.cshtml.
/// </summary>
public sealed class RepoSettings
{
    public bool Enabled { get; set; }
    public string? Provider { get; set; }
    public string Gate { get; set; } = "high";
    public bool ScanDrafts { get; set; }
    public bool Trial { get; set; }
    /// <summary>True: the AI reviews the PR. False: built-in checks only. Null (not posted) keeps the current value.</summary>
    public bool? AiReview { get; set; }
    /// <summary>F75: quality findings may fail a PR. Null (not posted) keeps the current value.</summary>
    public bool? QualityGate { get; set; }
    /// <summary>Scanner id to "switched on". Only the ids that were posted change; the form posts every registered scanner.</summary>
    public Dictionary<string, bool> Scanners { get; set; } = [];

    public static RepoSettings From(RepoRow r, IEnumerable<string> scannerIds)
    {
        var off = r.DisabledScannerSet;
        return new() { Enabled = r.Enabled, Provider = r.Provider, Gate = r.Gate, ScanDrafts = r.ScanDrafts, Trial = r.Trial, AiReview = !r.BuiltInOnly, QualityGate = r.QualityGate,
            Scanners = scannerIds.ToDictionary(id => id, id => !off.Contains(id), StringComparer.Ordinal) };
    }

    /// <summary>The posted values with everything that was not posted taken from <paramref name="current"/>.</summary>
    public RepoSettings MergedOver(RepoSettings current)
    {
        var scanners = new Dictionary<string, bool>(current.Scanners, StringComparer.Ordinal);
        foreach (var (k, v) in Scanners) scanners[k] = v;
        return new() { Enabled = Enabled, Provider = Provider, Gate = Gate, ScanDrafts = ScanDrafts, Trial = Trial, AiReview = AiReview ?? current.AiReview, QualityGate = QualityGate ?? current.QualityGate, Scanners = scanners };
    }

    /// <summary>Changed settings as name to (old, new). Never contains secrets: settings are plain switches and names.</summary>
    public Dictionary<string, (string Old, string New)> Diff(RepoSettings old)
    {
        Dictionary<string, (string, string)> d = [];
        static string B(bool? b) => (b ?? false).ToString().ToLowerInvariant();
        void Add(string name, string a, string b) { if (a != b) d[name] = (a, b); }
        Add("enabled", B(old.Enabled), B(Enabled));
        Add("provider", old.Provider ?? "default", Provider ?? "default");
        Add("gate", old.Gate, Gate);
        Add("scanDrafts", B(old.ScanDrafts), B(ScanDrafts));
        Add("trial", B(old.Trial), B(Trial));
        Add("aiReview", B(old.AiReview), B(AiReview));
        Add("qualityGate", B(old.QualityGate), B(QualityGate));
        foreach (var id in Scanners.Keys.Order(StringComparer.Ordinal))
            Add("scanner:" + id, B(old.Scanners.GetValueOrDefault(id, true)), B(Scanners[id]));
        return d;
    }

    public List<string> Validate(IEnumerable<string> providerNames, IReadOnlyCollection<string> scannerIds)
    {
        List<string> e = [];
        if (!Severities.All.Contains(Gate ?? "")) e.Add("Gate must be one of: " + string.Join(", ", Severities.All) + ".");
        if (Provider is not null && !providerNames.Contains(Provider, StringComparer.OrdinalIgnoreCase)) e.Add("Provider is not configured.");
        // The list of scanners is the registered one; a posted id that is not in it is refused, never stored.
        if (Scanners.Keys.Any(k => !scannerIds.Contains(k, StringComparer.Ordinal))) e.Add("Unknown scanner.");
        return e;
    }
}

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class EditModel(RepoStore repos, AuditStore audit, IOptions<PrScanOptions> options, IEnumerable<IScanner> scanners, NotifyStore notifyStore, NotificationSender notifySender) : PageModel
{
    public RepoRow Repo { get; private set; } = null!;
    public List<string> ProviderNames { get; private set; } = [];
    public List<string> Errors { get; private set; } = [];
    /// <summary>The registered scanners, for the checkboxes: the list is never written down in the page.</summary>
    public List<(string Id, string Label)> ScannerChoices { get; private set; } = [];

    [BindProperty] public RepoSettings Settings { get; set; } = new();
    [BindProperty] public NotifyForm Notify { get; set; } = new();
    public RepoNotify NotifyCurrent { get; private set; } = null!;
    public List<string> NotifyErrors { get; private set; } = [];
    public List<(string Channel, bool Ok, string Message)> NotifyTest { get; private set; } = [];
    public bool NotifySaved => Request.Query["notify"] == "saved";

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings = RepoSettings.From(Repo, ScannerChoices.Select(x => x.Id));
        Notify = NotifyForm.From(NotifyCurrent);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings.Provider = string.IsNullOrWhiteSpace(Settings.Provider) ? null : Settings.Provider.Trim();
        // The form never carries more than these fields, and each is checked against the configured lists.
        var ids = ScannerChoices.Select(x => x.Id).ToList();
        Errors = Settings.Validate(ProviderNames, ids);
        // A value that is not a switch ("maybe") would otherwise be read as off.
        if (ModelState.TryGetValue("Settings.Trial", out var trial) && trial.Errors.Count > 0)
        {
            Errors.Add("Trial mode must be on or off.");
            ModelState.Remove("Settings.Trial"); // the checkbox cannot be drawn from a value that is not a switch
        }
        if (Errors.Count > 0) { Response.StatusCode = StatusCodes.Status400BadRequest; Notify = NotifyForm.From(NotifyCurrent); return Page(); }

        var old = RepoSettings.From(Repo, ids);
        Settings = Settings.MergedOver(old);
        var changes = Settings.Diff(old);
        if (changes.Count == 0) return RedirectToPage("/Admin/Repos/Edit", new { id, msg = "nochange" });

        var provider = Settings.Provider is null ? null : ProviderNames.First(n => n.Equals(Settings.Provider, StringComparison.OrdinalIgnoreCase));
        await repos.UpdateSettingsAsync(id, Settings.Enabled, provider, Settings.Gate, Settings.ScanDrafts, ct);
        // Ids that are switched off but not registered any more are kept as they are; they do nothing.
        var disabled = Repo.DisabledScannerSet.Where(x => !ids.Contains(x)).Concat(ids.Where(x => !Settings.Scanners[x]));
        await repos.SetBuiltInAsync(id, !(Settings.AiReview ?? true), disabled, ct);
        await repos.SetQualityGateAsync(id, Settings.QualityGate ?? false, ct);
        await repos.SetTrialAsync(id, Settings.Trial, ct);
        var detail = JsonSerializer.Serialize(new
        {
            repo = Repo.Project + "/" + Repo.Name,
            id,
            changes = changes.ToDictionary(c => c.Key, c => new { old = c.Value.Old, @new = c.Value.New }),
        });
        await audit.AddAsync(User.AuditActor(), "repo-settings", detail, ct);
        return RedirectToPage("/Admin/Repos/Edit", new { id, msg = "saved" });
    }

    public async Task<IActionResult> OnPostNotifyAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings = RepoSettings.From(Repo, ScannerChoices.Select(x => x.Id));
        var (emails, errors) = Addresses.Parse(Notify.Emails);
        var change = NotifyStore.TeamsChange.Keep;
        var url = Notify.TeamsUrl.Trim();
        if (Notify.ClearTeams && url.Length > 0) errors.Add("Either type a new Teams webhook URL or tick remove, not both.");
        else if (Notify.ClearTeams) change = NotifyStore.TeamsChange.Clear;
        else if (url.Length > 0)
        {
            if (Addresses.IsValidWebhook(url, options.Value.Notify)) change = NotifyStore.TeamsChange.Replace;
            else errors.Add("The Teams webhook URL must be an https URL.");
        }
        if (errors.Count > 0)
        {
            NotifyErrors = errors;
            Notify.TeamsUrl = "";
            Response.StatusCode = StatusCodes.Status400BadRequest;
            return Page();
        }
        var old = NotifyCurrent;
        await notifyStore.SaveAsync(id, emails, Notify.OnGateFailed, Notify.OnScanError, Notify.OnPassedAfterFailing, change, url, ct);
        // The audit line never holds the webhook URL: only that it was set, replaced or cleared.
        var detail = JsonSerializer.Serialize(new
        {
            repo = Repo.Project + "/" + Repo.Name,
            id,
            emails = $"{old.EmailList.Count} -> {emails.Count}",
            onGateFailed = $"{old.OnGateFailed} -> {Notify.OnGateFailed}",
            onScanError = $"{old.OnScanError} -> {Notify.OnScanError}",
            onPassedAfterFailing = $"{old.OnPassedAfterFailing} -> {Notify.OnPassedAfterFailing}",
            teams = change switch { NotifyStore.TeamsChange.Replace => old.HasTeams ? "replaced" : "set", NotifyStore.TeamsChange.Clear => "cleared", _ => old.HasTeams ? "unchanged (set)" : "unchanged (not set)" },
        });
        await audit.AddAsync(User.AuditActor(), "repo-notify", detail, ct);
        return RedirectToPage("/Admin/Repos/Edit", new { id, notify = "saved" });
    }

    public async Task<IActionResult> OnPostTestNotifyAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings = RepoSettings.From(Repo, ScannerChoices.Select(x => x.Id));
        Notify = NotifyForm.From(NotifyCurrent); // the test uses what is saved, never what is typed
        NotifyTest = await notifySender.SendTestAsync(Repo, ct);
        if (NotifyTest.Count == 0) NotifyErrors = ["Nothing to test: save an email address or a Teams webhook URL first."];
        await audit.AddAsync(User.AuditActor(), "repo-notify-test", JsonSerializer.Serialize(new { repo = Repo.Project + "/" + Repo.Name, id, results = NotifyTest.Select(t => $"{t.Channel}: {(t.Ok ? "ok" : "failed")}") }), ct);
        return Page();
    }

    private async Task<bool> LoadAsync(string id, CancellationToken ct)
    {
        var r = await repos.GetAsync(id, ct);
        if (r is null) return false;
        Repo = r;
        NotifyCurrent = await notifyStore.GetAsync(id, ct);
        ProviderNames = options.Value.Providers.Keys.Order(StringComparer.OrdinalIgnoreCase).ToList();
        ScannerChoices = [.. scanners.Select(x => (x.Id, x.Label))];
        return true;
    }
}

public sealed class NotifyForm
{
    public string Emails { get; set => field = value ?? ""; } = "";
    public string TeamsUrl { get; set => field = value ?? ""; } = "";
    public bool ClearTeams { get; set; }
    public bool OnGateFailed { get; set; } = true;
    public bool OnScanError { get; set; } = true;
    public bool OnPassedAfterFailing { get; set; }

    public static NotifyForm From(RepoNotify n) => new()
    {
        Emails = string.Join('\n', n.EmailList), OnGateFailed = n.OnGateFailed, OnScanError = n.OnScanError, OnPassedAfterFailing = n.OnPassedAfterFailing,
    };
}
