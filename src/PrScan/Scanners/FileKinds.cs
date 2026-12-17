using System.Text;
using System.Text.RegularExpressions;

namespace PrScan.Scanners;

/// <summary>What a path is, how comments look in it, and glob matching, all with NonBacktracking expressions.</summary>
public static class FileKinds
{
    public static readonly string[] Languages = ["js", "ts", "cs", "py", "dockerfile", "yaml", "json", "xml"];

    /// <summary>The language id of a path (by extension or file name), or null.</summary>
    public static string? Language(string path)
    {
        var name = path[(path.LastIndexOf('/') + 1)..];
        var lower = name.ToLowerInvariant();
        if (lower.StartsWith("dockerfile", StringComparison.Ordinal) || lower.StartsWith("containerfile", StringComparison.Ordinal) || lower.EndsWith(".dockerfile", StringComparison.Ordinal)) return "dockerfile";
        return Path.GetExtension(lower) switch
        {
            ".js" or ".jsx" or ".mjs" or ".cjs" => "js",
            ".ts" or ".tsx" or ".mts" or ".cts" => "ts",
            ".cs" => "cs",
            ".py" => "py",
            ".yml" or ".yaml" => "yaml",
            ".json" => "json",
            ".config" or ".xml" => "xml",
            _ => null,
        };
    }

    private static readonly HashSet<string> TextExtensions = new(StringComparer.Ordinal)
    {
        ".sql", ".config", ".ps1", ".psm1", ".psd1", ".resx", ".txt", ".md", ".json", ".xml", ".yml", ".yaml", ".csv", ".ini", ".cfg", ".conf", ".props", ".targets",
        ".csproj", ".vbproj", ".fsproj", ".sln", ".cs", ".vb", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".sh", ".bash", ".bat", ".cmd", ".html", ".htm",
        ".css", ".scss", ".env", ".properties", ".toml", ".tf", ".rb", ".go", ".java", ".kt", ".php", ".cshtml", ".razor", ".aspx", ".ascx", ".svg", ".rs", ".swift",
        ".pem", ".key", ".cer", ".crt", ".settings", ".manifest", ".nuspec", ".rdl", ".vue", ".svelte", ".log", ".tsv", ".ldif", ".reg", ".inf",
    };

    private static readonly HashSet<string> BinaryExtensions = new(StringComparer.Ordinal)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".psd", ".zip", ".gz", ".tgz", ".7z", ".rar", ".tar", ".bz2", ".xz",
        ".nupkg", ".jar", ".war", ".whl", ".dll", ".exe", ".pdb", ".so", ".dylib", ".lib", ".a", ".o", ".obj", ".class", ".pyc", ".wasm", ".msi",
        ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".mp3", ".mp4", ".wav", ".ogg",
        ".webm", ".mov", ".avi", ".pfx", ".p12", ".snk", ".db", ".sqlite", ".mdf", ".ldf", ".bak", ".bin", ".dat",
    };

    /// <summary>True when the extension says the file is an ordinary binary kind (an image, an archive, a library), so skipping it needs no note.</summary>
    public static bool LooksLikeKnownBinary(string path) => BinaryExtensions.Contains(Path.GetExtension(path).ToLowerInvariant());

    /// <summary>True when the extension or the name says the file is text, so a "binary" verdict for it deserves a note in the report.</summary>
    public static bool LooksLikeText(string path)
    {
        if (Language(path) is not null) return true;
        var name = path[(path.LastIndexOf('/') + 1)..].ToLowerInvariant();
        if (name is "makefile" or "jenkinsfile" or "procfile" or "gemfile" or ".gitignore" or ".gitattributes" or ".editorconfig" or ".npmrc" or ".env") return true;
        return TextExtensions.Contains(Path.GetExtension(name));
    }

    public static CommentStyle Style(string? language) => language switch
    {
        "js" or "ts" or "cs" => CommentStyle.C,
        "py" or "dockerfile" or "yaml" => CommentStyle.Hash,
        "xml" => CommentStyle.Xml,
        _ => CommentStyle.None,
    };

    /// <summary>`*` stays inside a folder, `**` crosses folders, `?` is one character. A pattern without '/' matches the file name at any depth.</summary>
    public static Regex Glob(string glob)
    {
        var sb = new StringBuilder("^");
        if (!glob.Contains('/')) sb.Append("(?:.*/)?");
        for (var i = 0; i < glob.Length; i++)
        {
            var c = glob[i];
            if (c == '*')
            {
                if (i + 1 < glob.Length && glob[i + 1] == '*')
                {
                    i++;
                    if (i + 1 < glob.Length && glob[i + 1] == '/') { i++; sb.Append("(?:.*/)?"); }
                    else sb.Append(".*");
                }
                else sb.Append("[^/]*");
            }
            else if (c == '?') sb.Append("[^/]");
            else sb.Append(Regex.Escape(c.ToString()));
        }
        sb.Append('$');
        return Rx.Make(sb.ToString(), ignoreCase: true);
    }

    /// <summary>The code with comments blanked out (same length), so rules see only code and strings. Block comments span lines.</summary>
    public static string[] StripComments(string[] lines, CommentStyle style)
    {
        if (style == CommentStyle.None) return lines;
        var result = new string[lines.Length];
        var inBlock = false;
        for (var n = 0; n < lines.Length; n++)
        {
            var line = lines[n];
            if (line.Length == 0) { result[n] = line; continue; }
            var chars = line.ToCharArray();
            var i = 0;
            char quote = '\0';
            void Blank(int from, int to) { for (var k = from; k < to && k < chars.Length; k++) chars[k] = ' '; }
            while (i < chars.Length)
            {
                if (inBlock)
                {
                    var end = style == CommentStyle.Xml ? line.IndexOf("-->", i, StringComparison.Ordinal) : line.IndexOf("*/", i, StringComparison.Ordinal);
                    var stop = end < 0 ? chars.Length : end + (style == CommentStyle.Xml ? 3 : 2);
                    Blank(i, stop);
                    i = stop;
                    if (end >= 0) inBlock = false;
                    continue;
                }
                var ch = chars[i];
                if (style == CommentStyle.Xml)
                {
                    if (string.CompareOrdinal(line, i, "<!--", 0, 4) == 0) { inBlock = true; Blank(i, i + 4); i += 4; continue; }
                    i++;
                    continue;
                }
                if (quote != '\0')
                {
                    if (ch == '\\') i++;
                    else if (ch == quote) quote = '\0';
                    i++;
                    continue;
                }
                if (ch is '"' or '\'' or '`') { quote = ch; i++; continue; }
                if (style == CommentStyle.C && ch == '/' && i + 1 < chars.Length)
                {
                    if (chars[i + 1] == '/') { Blank(i, chars.Length); break; }
                    if (chars[i + 1] == '*') { inBlock = true; Blank(i, i + 2); i += 2; continue; }
                }
                if (style == CommentStyle.Hash && ch == '#' && (i == 0 || char.IsWhiteSpace(chars[i - 1]))) { Blank(i, chars.Length); break; }
                i++;
            }
            result[n] = new string(chars);
        }
        return result;
    }
}

public enum CommentStyle { None, C, Hash, Xml }
