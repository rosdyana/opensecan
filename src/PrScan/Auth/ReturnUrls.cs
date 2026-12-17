namespace PrScan.Auth;

/// <summary>Return URLs after sign-in must stay on this site: a path starting with one slash, nothing else.</summary>
public static class ReturnUrls
{
    public static bool IsSafe(string? url)
    {
        if (string.IsNullOrEmpty(url) || url.Length > 2000) return false;
        if (url[0] != '/') return false;
        if (url.Length > 1 && (url[1] == '/' || url[1] == '\\')) return false;
        foreach (var ch in url) if (char.IsControl(ch) || ch == '\\') return false;
        return Uri.TryCreate(url, UriKind.Relative, out _);
    }

    /// <summary>The URL when safe, otherwise the site root (including the path base).</summary>
    public static string Safe(string? url, PathString pathBase) => IsSafe(url) ? url! : (pathBase.HasValue ? pathBase.Value! : "") + "/";
}
