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
public sealed record NotCheckedItem(string File, string Reason, string? Ecosystem = null, string? Package = null, string? Version = null)
{
    /// <summary>Set by the analyzer: the same item (same file, package and reason) was already the case in the base commit, so it is not news.</summary>
    public bool InBase { get; init; }
}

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

    /// <summary>A copy of this result for the same content found at another path: only the file name inside each item changes.</summary>
    public ParseResult Relocate(string from, string to)
    {
        var r = new ParseResult { GoModComplete = GoModComplete, DeclaredRanges = DeclaredRanges, NotCheckedOverflow = NotCheckedOverflow };
        r.Packages.AddRange(Packages.Select(p => p.File == from ? p with { File = to } : p));
        r.NotChecked.AddRange(NotChecked.Select(n => n.File == from ? n with { File = to } : n));
        r.CentralReferences.AddRange(CentralReferences);
        foreach (var kv in CentralVersions) r.CentralVersions[kv.Key] = kv.Value;
        return r;
    }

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
    /// <summary>Per commit: bytes read across all manifests (each distinct blob counts once).</summary>
    public long MaxTotalBytes { get; init; } = 256L * 1024 * 1024;
    /// <summary>Per commit: package entries across all manifests (a blob found under several paths counts at each path).</summary>
    public long MaxTotalEntries { get; init; } = 2_000_000;
    public static ParseLimits Default { get; } = new();
}

/// <summary>npm version fields: resolves "npm:real-name@1.2.3" aliases and rejects git, tarball and file references.</summary>
internal static class NpmVersions
{
    /// <returns>false with a reason when the entry cannot be checked against registry advisories.</returns>
    public static bool TryResolve(string name, string version, out string realName, out string realVersion, out string? reason)
    {
        realName = name;
        realVersion = version;
        reason = null;
        if (version.StartsWith("npm:", StringComparison.Ordinal))
        {
            var rest = version[4..];
            var at = rest.LastIndexOf('@');
            if (at <= 0 || at == rest.Length - 1) { reason = "aliased package (npm: alias) without a readable real name and version"; return false; }
            realName = rest[..at];
            realVersion = rest[(at + 1)..];
        }
        if (realVersion.Length == 0 || realVersion.Contains(':', StringComparison.Ordinal) || realVersion.Contains('/', StringComparison.Ordinal) || realVersion.Any(char.IsWhiteSpace))
        {
            reason = "version is a git, tarball or file reference, not a registry version";
            return false;
        }
        return true;
    }
}
