namespace PrScan.Dependencies;

/// <summary>Ecosystem names exactly as OSV spells them (also used as the archive folder name).</summary>
public static class Ecosystems
{
    public const string Npm = "npm";
    public const string NuGet = "NuGet";
    public const string PyPI = "PyPI";
    public const string Maven = "Maven";
    public const string Go = "Go";

    public static readonly string[] All = [Npm, NuGet, PyPI, Maven, Go];

    public static string? Canonical(string? name) =>
        All.FirstOrDefault(e => string.Equals(e, name, StringComparison.OrdinalIgnoreCase));

    /// <summary>Key under which names are stored and looked up. Must be identical on import and lookup.</summary>
    public static string NameKey(string ecosystem, string name) => ecosystem switch
    {
        NuGet => name.ToLowerInvariant(),
        PyPI => NormalizePyPiName(name),
        _ => name,
    };

    /// <summary>PEP 503: lower case, runs of '-', '_' and '.' become one '-'.</summary>
    public static string NormalizePyPiName(string name)
    {
        var sb = new System.Text.StringBuilder(name.Length);
        var lastSep = false;
        foreach (var ch in name)
        {
            if (ch is '-' or '_' or '.') { if (!lastSep) sb.Append('-'); lastSep = true; }
            else { sb.Append(char.ToLowerInvariant(ch)); lastSep = false; }
        }
        return sb.ToString();
    }
}

public enum DependencyKind { Unknown, Direct, Transitive, Dev }

/// <summary>
/// One package version found in a manifest or lock file. Name and Version are raw strings from an untrusted PR file:
/// whoever publishes them (comments, summary, report) must neutralize Markdown, HTML and mentions.
/// </summary>
public sealed record PackageRef(string Ecosystem, string Name, string Version, string File, int Line = 0, DependencyKind Kind = DependencyKind.Unknown);

/// <summary>Something that could not be checked, with a reason. Never silently dropped. File, Package and Reason come from untrusted input.</summary>
public sealed record NotCheckedItem(string File, string Reason, string? Ecosystem = null, string? Package = null, string? Version = null);

/// <summary>Result of parsing one file.</summary>
public sealed class ParseResult
{
    public const int MaxItemDetails = 50;

    public List<PackageRef> Packages { get; } = [];
    public List<NotCheckedItem> NotChecked { get; } = [];
    /// <summary>Item-level "not checked" entries beyond <see cref="MaxItemDetails"/>, counted but not listed.</summary>
    public int NotCheckedOverflow { get; private set; }

    /// <summary>For go.mod: true when the go directive is 1.17 or newer, so go.mod lists every dependency.</summary>
    public bool GoModComplete { get; set; }

    /// <summary>For package.json: number of declared dependency ranges (needs a lock file to be checked).</summary>
    public int DeclaredRanges { get; set; }
    /// <summary>For csproj-like files: PackageReference items that rely on Directory.Packages.props.</summary>
    public List<(string Name, int Line, DependencyKind Kind)> CentralReferences { get; } = [];
    /// <summary>For Directory.Packages.props: central versions by name (case-insensitive).</summary>
    public Dictionary<string, (string Version, int Line)> CentralVersions { get; } = new(StringComparer.OrdinalIgnoreCase);

    public void Skip(string file, string reason, string? ecosystem = null, string? package = null, string? version = null)
    {
        if (NotChecked.Count < MaxItemDetails) NotChecked.Add(new(file, reason, ecosystem, package, version));
        else NotCheckedOverflow++;
    }
}

public sealed class PackageSet
{
    public static readonly PackageSet Empty = new([], []);

    public PackageSet(IReadOnlyList<PackageRef> packages, IReadOnlyList<NotCheckedItem> notChecked, bool listingFailed = false)
    {
        Packages = packages;
        NotChecked = notChecked;
        ListingFailed = listingFailed;
    }

    /// <summary>The commit's file list could not be read at all, so the set says nothing about what the commit contains.</summary>
    public bool ListingFailed { get; }

    public IReadOnlyList<PackageRef> Packages { get; }
    public IReadOnlyList<NotCheckedItem> NotChecked { get; }
}

/// <summary>A hard limit was hit (size, depth, entries, token length). Always becomes "not checked" with this message.</summary>
public sealed class ParseLimitException(string message) : Exception(message);

public sealed class ParseLimits
{
    public long MaxFileBytes { get; init; } = 100L * 1024 * 1024;
    public int MaxDepth { get; init; } = 64;
    public int MaxEntries { get; init; } = 1_000_000;
    public int MaxTokenBytes { get; init; } = 1024 * 1024;
    public int MaxLineChars { get; init; } = 256 * 1024;
    public int MaxNameChars { get; init; } = 1024;
    public static ParseLimits Default { get; } = new();
}
