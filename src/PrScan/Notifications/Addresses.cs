using MimeKit;
using PrScan.Options;

namespace PrScan.Notifications;

public static class Addresses
{
    public const int MaxRecipients = 20;

    /// <summary>A bare address (no display name, no list, no control characters).</summary>
    public static bool IsValid(string? s)
    {
        if (string.IsNullOrWhiteSpace(s) || s.Length > 254 || s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '<' or '>' or ',' or ';' or '"')) return false;
        return MailboxAddress.TryParse(s, out var m) && m.Address == s && m.Address.Count(c => c == '@') == 1;
    }

    /// <summary>Splits on commas, semicolons and line breaks; every part must be an address.</summary>
    public static (List<string> Addresses, List<string> Errors) Parse(string? text)
    {
        List<string> list = [], errors = [];
        foreach (var part in (text ?? "").Split([',', ';', '\n', '\r'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
        {
            if (!IsValid(part)) { errors.Add("Not an email address: " + (part.Length > 60 ? part[..60] + "..." : part)); continue; }
            if (!list.Contains(part, StringComparer.OrdinalIgnoreCase)) list.Add(part);
        }
        if (list.Count > MaxRecipients) errors.Add($"At most {MaxRecipients} email addresses.");
        return (list, errors);
    }

    public static bool IsLoopbackHost(string host) =>
        host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (System.Net.IPAddress.TryParse(host.Trim('[', ']'), out var ip) && System.Net.IPAddress.IsLoopback(ip));

    /// <summary>https only; http is accepted for a loopback host when the test-only option is on. No user info.</summary>
    public static bool IsValidWebhook(string? url, NotifyOptions o) =>
        url is { Length: > 0 and <= 2048 } && Uri.TryCreate(url, UriKind.Absolute, out var u) && u.UserInfo.Length == 0 && u.Host.Length > 0
        && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && o.AllowHttpLoopbackWebhook && u.IsLoopback));
}
