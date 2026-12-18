using System.Globalization;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Pages;

public static class Fmt
{
    public static string Time(DateTime? t) => t is null ? "" : t.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public static string Iso(DateTime? t) => t is null ? "" : t.Value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture);

    public static string Duration(DateTime? from, DateTime? to)
    {
        if (from is null || to is null) return "";
        var d = to.Value - from.Value;
        if (d < TimeSpan.Zero) d = TimeSpan.Zero;
        return d.TotalMinutes >= 1 ? $"{(int)d.TotalMinutes} min {d.Seconds} s" : $"{d.TotalSeconds:F1} s";
    }

    public static string ShortSha(string s) => s.Length > 12 ? s[..12] : s;

    public static string Number(long n) => n.ToString("N0", CultureInfo.InvariantCulture);

    public static string RepoName(RepoRow? r, string fallbackId) => r is null ? fallbackId : r.Project + " / " + r.Name;

    /// <summary>Link to the PR in Azure DevOps, built only from the configured collection URL and the repo names stored from Azure DevOps.</summary>
    public static string? PullRequestUrl(AdoOptions ado, RepoRow? repo, int prId)
    {
        if (repo is null || !Uri.TryCreate(ado.CollectionUrl, UriKind.Absolute, out var u) || u.Scheme != Uri.UriSchemeHttps) return null;
        return $"{ado.CollectionUrl.TrimEnd('/')}/{Uri.EscapeDataString(repo.Project)}/_git/{Uri.EscapeDataString(repo.Name)}/pullrequest/{prId}";
    }
}

/// <summary>Short messages the pages can show after an action. The query string only picks a key, so no text is ever reflected.</summary>
public static class Notices
{
    public static readonly Dictionary<string, string> Known = new()
    {
        ["rescan-queued"] = "Re-scan queued.",
        ["rescan-refused"] = "Re-scan was not started: the repository is disabled or the PR is no longer active.",
        ["rescan-ado"] = "Re-scan was not started: Azure DevOps could not be reached.",
        ["token-revoked"] = "Token revoked.",
        ["token-missing"] = "No such token.",
        ["saved"] = "Settings saved.",
        ["nochange"] = "Nothing changed.",
        ["refreshed"] = "Repository list refreshed from Azure DevOps.",
        ["osv-started"] = "Vulnerability database update started in the background. Reload this page to see the result.",
        ["osv-running"] = "An update is already running.",
        ["osv-off"] = "Vulnerability database updates are switched off (PrScan:Osv:Enabled is false and no LocalFolder is set).",
        ["role-changed"] = "Role changed.",
        ["user-disabled"] = "Person disabled: they are signed out and their tokens stop working.",
        ["user-enabled"] = "Person enabled.",
        ["last-admin"] = "Refused: PrScan must keep at least one enabled Admin.",
        ["user-missing"] = "No such person, or the role is not valid.",
        ["fp-added"] = "Marked as a false positive. Later scans of this repository will not report it again.",
        ["fp-reason"] = "A reason is required, at most 500 characters.",
        ["fp-ado"] = "Not saved: Azure DevOps could not be reached to update the thread.",
        ["fp-gone"] = "That finding is not open in this scan any more.",
        ["fp-removed"] = "False positive removed. Later scans will report it again.",
        ["fp-missing"] = "No such false positive.",
        ["refresh-failed"] = "Azure DevOps could not be reached.",
    };

    public static string? Lookup(string? key) => key is not null && Known.TryGetValue(key, out var v) ? v : null;
}
