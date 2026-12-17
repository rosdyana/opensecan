using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Options;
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

    public static RepoSettings From(RepoRow r) => new() { Enabled = r.Enabled, Provider = r.Provider, Gate = r.Gate, ScanDrafts = r.ScanDrafts, Trial = r.Trial };

    /// <summary>Changed settings as name to (old, new). Never contains secrets: settings are plain switches and names.</summary>
    public Dictionary<string, (string Old, string New)> Diff(RepoSettings old)
    {
        Dictionary<string, (string, string)> d = [];
        void Add(string name, string a, string b) { if (a != b) d[name] = (a, b); }
        Add("enabled", old.Enabled.ToString().ToLowerInvariant(), Enabled.ToString().ToLowerInvariant());
        Add("provider", old.Provider ?? "default", Provider ?? "default");
        Add("gate", old.Gate, Gate);
        Add("scanDrafts", old.ScanDrafts.ToString().ToLowerInvariant(), ScanDrafts.ToString().ToLowerInvariant());
        Add("trial", old.Trial.ToString().ToLowerInvariant(), Trial.ToString().ToLowerInvariant());
        return d;
    }

    public List<string> Validate(IEnumerable<string> providerNames)
    {
        List<string> e = [];
        if (!Severities.All.Contains(Gate ?? "")) e.Add("Gate must be one of: " + string.Join(", ", Severities.All) + ".");
        if (Provider is not null && !providerNames.Contains(Provider, StringComparer.OrdinalIgnoreCase)) e.Add("Provider is not configured.");
        return e;
    }
}

[Authorize(Policy = Roles.AdminPolicy)]
public sealed class EditModel(RepoStore repos, AuditStore audit, IOptions<PrScanOptions> options) : PageModel
{
    public RepoRow Repo { get; private set; } = null!;
    public List<string> ProviderNames { get; private set; } = [];
    public List<string> Errors { get; private set; } = [];

    [BindProperty] public RepoSettings Settings { get; set; } = new();

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings = RepoSettings.From(Repo);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken ct)
    {
        if (!await LoadAsync(id, ct)) return NotFound();
        Settings.Provider = string.IsNullOrWhiteSpace(Settings.Provider) ? null : Settings.Provider.Trim();
        // The form never carries more than these fields, and each is checked against the configured lists.
        Errors = Settings.Validate(ProviderNames);
        // A value that is not a switch ("maybe") would otherwise be read as off.
        if (ModelState.TryGetValue("Settings.Trial", out var trial) && trial.Errors.Count > 0)
        {
            Errors.Add("Trial mode must be on or off.");
            ModelState.Remove("Settings.Trial"); // the checkbox cannot be drawn from a value that is not a switch
        }
        if (Errors.Count > 0) { Response.StatusCode = StatusCodes.Status400BadRequest; return Page(); }

        var old = RepoSettings.From(Repo);
        var changes = Settings.Diff(old);
        if (changes.Count == 0) return RedirectToPage("/Admin/Repos/Edit", new { id, msg = "nochange" });

        var provider = Settings.Provider is null ? null : ProviderNames.First(n => n.Equals(Settings.Provider, StringComparison.OrdinalIgnoreCase));
        await repos.UpdateSettingsAsync(id, Settings.Enabled, provider, Settings.Gate, Settings.ScanDrafts, ct);
        await repos.SetTrialAsync(id, Settings.Trial, ct);
        var detail = JsonSerializer.Serialize(new
        {
            repo = Repo.Project + "/" + Repo.Name,
            id,
            changes = changes.ToDictionary(c => c.Key, c => new { old = c.Value.Old, @new = c.Value.New }),
        });
        await audit.AddAsync(User.Actor(), "repo-settings", detail, ct);
        return RedirectToPage("/Admin/Repos/Edit", new { id, msg = "saved" });
    }

    private async Task<bool> LoadAsync(string id, CancellationToken ct)
    {
        var r = await repos.GetAsync(id, ct);
        if (r is null) return false;
        Repo = r;
        ProviderNames = options.Value.Providers.Keys.Order(StringComparer.OrdinalIgnoreCase).ToList();
        return true;
    }
}
