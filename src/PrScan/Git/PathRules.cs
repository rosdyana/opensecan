namespace PrScan.Git;

/// <summary>Validation for every path or pattern that came from the model before it reaches git.</summary>
public static class PathRules
{
    public static string? Validate(string? path, bool allowEmpty = false)
    {
        if (string.IsNullOrEmpty(path)) return allowEmpty ? null : "path is required";
        if (path.Length > 1024) return "path is too long";
        if (path[0] == '/') return "absolute paths are not allowed";
        if (path[0] == '-') return "path must not start with '-'";
        if (path[0] == ':') return "path must not start with ':'";
        foreach (var ch in path)
        {
            if (ch == '\\') return "backslashes are not allowed";
            if (ch < 0x20 || ch == 0x7f) return "control characters are not allowed";
        }
        foreach (var seg in path.Split('/'))
            if (seg == "..") return "'..' is not allowed";
        return null;
    }

    public static string? ValidatePattern(string? pattern)
    {
        if (string.IsNullOrEmpty(pattern)) return "pattern is required";
        if (pattern.Length > 500) return "pattern is too long";
        foreach (var ch in pattern)
            if ((ch < 0x20 && ch != '\t') || ch == 0x7f) return "control characters are not allowed";
        return null;
    }

    public static bool IsSha(string s) => s.Length == 40 && s.All(Uri.IsHexDigit);

    /// <summary>Ref names from Azure DevOps: must be under refs/, no whitespace, control or git-special characters.</summary>
    public static bool IsSafeRef(string r)
    {
        if (!r.StartsWith("refs/", StringComparison.Ordinal) || r.Length > 512) return false;
        if (r.Contains("..") || r.Contains("//") || r.EndsWith('/') || r.EndsWith(".lock", StringComparison.Ordinal) || r.Contains("@{")) return false;
        foreach (var ch in r)
            if (ch <= ' ' || ch == 0x7f || "~^:?*[\\".Contains(ch)) return false;
        return true;
    }

    public static bool IsSafeRepoId(string id) => id.Length is > 0 and <= 64 && id.All(c => char.IsAsciiLetterOrDigit(c) || c == '-');
}
