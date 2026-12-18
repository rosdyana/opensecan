using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan.Scanners;

/// <summary>A finding as a scanner reports it. <see cref="Basis"/> (a normalized line, or an HMAC for a secret) makes its identity and is never stored.</summary>
public sealed record ScannerFinding(
    string RuleId, string Severity, string Category, string File, int Line, string Title, string Body, string? Suggestion,
    string LineText, string Basis, bool Anchored, bool Existing = false);

/// <summary>
/// What one scanner did. <see cref="Unscanned"/> are changed files it could not (fully) scan because of a limit: their open findings
/// stay open. <see cref="Skipped"/> says why, for the report; nothing is ever dropped without a line there.
/// </summary>
public sealed record ScannerResult(IReadOnlyList<ScannerFinding> Findings, IReadOnlySet<string> Unscanned, IReadOnlyList<Skipped> Skipped)
{
    /// <summary>Things the user must know although the scan did not fail, for example a missing vulnerability database. Shown in the summary comment and the report.</summary>
    public IReadOnlyList<string> Warnings { get; init; } = [];

    /// <summary>For files that cannot be listed in <see cref="Unscanned"/> because the scanner does not know the old findings: true means open findings in that file stay open.</summary>
    public Func<string, bool>? KeepOpen { get; init; }
}

public interface IScanner
{
    /// <summary>Stored as the finding's source, and used in the per-repository switches.</summary>
    string Id { get; }

    /// <summary>Short name for statuses and comments, for example "secrets".</summary>
    string Label { get; }

    Task<ScannerResult> ScanAsync(ScanInput input, CancellationToken ct);
}

/// <summary>A built-in finding with its identity. The fingerprint is unique within one scan, so it can be matched exactly next time.</summary>
public sealed record BuiltInFinding(string Source, ScannerFinding Finding, string Fingerprint);

public sealed record BuiltInRun(
    IReadOnlyList<BuiltInFinding> Findings, IReadOnlyDictionary<string, IReadOnlySet<string>> Unscanned,
    IReadOnlySet<string> EnabledIds, IReadOnlyList<Skipped> Skipped, IReadOnlyList<string> Labels)
{
    public static readonly BuiltInRun None = new([], new Dictionary<string, IReadOnlySet<string>>(), new HashSet<string>(), [], []);

    public IReadOnlyList<string> Warnings { get; init; } = [];
    public IReadOnlyDictionary<string, Func<string, bool>> KeepOpen { get; init; } = new Dictionary<string, Func<string, bool>>();
}

public static class BuiltInIdentity
{
    public static string Fingerprint(string source, string rule, string file, string basis) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(source + "\0" + rule + "\0" + file + "\0" + basis)));

    /// <summary>
    /// Findings are numbered in file and line order, so the same problem gets the same fingerprint in the next scan; two findings
    /// with one fingerprint (the same line twice) get the existing occurrence suffix. Existing problems never share a fingerprint with new ones.
    /// </summary>
    public static List<BuiltInFinding> Assign(string source, IEnumerable<ScannerFinding> found)
    {
        Dictionary<string, int> seen = [];
        List<BuiltInFinding> result = [];
        foreach (var f in found.OrderBy(f => f.File, StringComparer.Ordinal).ThenBy(f => f.Line).ThenBy(f => f.RuleId, StringComparer.Ordinal).ThenBy(f => f.Basis, StringComparer.Ordinal))
        {
            var basis = (f.Existing ? "existing:" : "") + f.Basis;
            var fp = Fingerprint(source, f.RuleId, f.File, basis);
            seen[fp] = seen.GetValueOrDefault(fp) + 1;
            if (seen[fp] > 1) fp = Fingerprint(source, f.RuleId, f.File, basis + "\0#" + seen[fp]);
            result.Add(new BuiltInFinding(source, f, fp));
        }
        return result;
    }
}

public enum LoadStatus { Ok, Binary, TooLarge, Unreadable }

/// <summary>
/// Decodes file bytes to text: UTF-8 (with or without BOM) and UTF-16 (BOM, or carefully guessed without one). Anything else that holds
/// NUL bytes is binary. Windows tools write UTF-16 .sql, .config, .ps1 and .resx files, which Git calls binary.
/// </summary>
public static class TextDecoder
{
    public static string? Decode(byte[] b, out bool utf16)
    {
        utf16 = false;
        if (b.Length >= 4 && b[0] == 0xFF && b[1] == 0xFE && b[2] == 0 && b[3] == 0) return null; // UTF-32
        if (b.Length >= 2 && b[0] == 0xFF && b[1] == 0xFE) return Utf16(b, 2, false, out utf16);
        if (b.Length >= 2 && b[0] == 0xFE && b[1] == 0xFF) return Utf16(b, 2, true, out utf16);
        var start = b.Length >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF ? 3 : 0;
        var probe = Math.Min(b.Length, 8000);
        if (Array.IndexOf(b, (byte)0, 0, probe) < 0) return Encoding.UTF8.GetString(b, start, b.Length - start);

        // No BOM and NUL bytes: text in UTF-16 has a zero in every second byte (for Latin text), and nothing else has.
        var n = probe / 2;
        if (n < 4 || b.Length % 2 != 0) return null;
        int even = 0, odd = 0;
        for (var i = 0; i < n; i++) { if (b[2 * i] == 0) even++; if (b[2 * i + 1] == 0) odd++; }
        if (odd >= n * 0.3 && even <= n * 0.02) return Utf16(b, 0, false, out utf16);
        if (even >= n * 0.3 && odd <= n * 0.02) return Utf16(b, 0, true, out utf16);
        return null;
    }

    private static string? Utf16(byte[] b, int offset, bool bigEndian, out bool utf16)
    {
        utf16 = false;
        if ((b.Length - offset) % 2 != 0) return null;
        string text;
        try { text = new UnicodeEncoding(bigEndian, false, throwOnInvalidBytes: true).GetString(b, offset, b.Length - offset); }
        catch (ArgumentException) { return null; }
        var odd = 0;
        foreach (var c in text)
            if (c < ' ' && c is not ('\t' or '\n' or '\r' or '\f') || c is '\uFFFE' or '\uFFFF') odd++;
        if (odd > text.Length / 100 + 2) return null;
        utf16 = true;
        return text;
    }

    /// <summary>Splits into lines (no line ending), blanking and counting lines longer than the limit.</summary>
    public static string[] Lines(string text, int maxLineChars, out int longLines)
    {
        var lines = text.Split('\n');
        if (lines.Length > 0 && lines[^1].Length == 0) lines = lines[..^1];
        longLines = 0;
        for (var i = 0; i < lines.Length; i++)
        {
            var l = lines[i];
            if (l.EndsWith('\r')) l = l[..^1];
            if (l.Length > maxLineChars) { l = ""; longLines++; }
            lines[i] = l;
        }
        return lines;
    }
}

/// <summary>The new version of one changed file, split into lines, with the lines the PR adds.</summary>
public sealed class LoadedFile(string path, LoadStatus status, string reason, string[] lines, bool[]? added, int longLines, bool textNamed = false)
{
    public string Path { get; } = path;
    public LoadStatus Status { get; } = status;
    public string Reason { get; } = reason;
    /// <summary>Lines longer than the limit are replaced by an empty line and counted in <see cref="LongLines"/>.</summary>
    public string[] Lines { get; } = lines;
    public int LongLines { get; } = longLines;
    public bool IsAdded(int line) => added is null || (line >= 1 && line <= added.Length && added[line - 1]);

    /// <summary>Why the file was not (fully) scanned, for the report; null when it was, or when it is a binary file nobody expects to scan.</summary>
    public string? NotScannedReason => Status switch
    {
        LoadStatus.TooLarge or LoadStatus.Unreadable => Reason,
        LoadStatus.Binary when textNamed => "the file looks like text by its name but holds binary data (not UTF-8 or UTF-16)",
        // Without this, one NUL byte in a file with no extension would hide a secret in it from the report.
        LoadStatus.Binary when !FileKinds.LooksLikeKnownBinary(Path) => "binary data in a file of no known binary type; it was not checked for secrets",
        _ when LongLines > 0 => $"{LongLines} line(s) are too long to scan; the rest of the file was scanned",
        _ => null,
    };

    /// <summary>True when the scanner could not read the whole file as text: open findings in it must stay open.</summary>
    public bool KeepOpen => Status != LoadStatus.Ok || LongLines > 0;
}

/// <summary>
/// Reads files of one scan for the scanners, one at a time, with a small cache so that scanners that run side by side read each file
/// once. Memory stays bounded: at most a few files of at most <c>MaxScanFileBytes</c> are held.
/// </summary>
public sealed class ScanFileLoader(GitService git, string repoId, string baseSha, string sourceSha, ScanOptions limits, CancellationToken scanToken)
{
    private const int CacheSize = 6;
    private const long MaxDiffBytes = 16L * 1024 * 1024;
    private readonly Dictionary<string, Task<LoadedFile>> _cache = new(StringComparer.Ordinal);
    private readonly Queue<string> _order = new();
    private readonly Lock _lock = new();

    public Task<LoadedFile> LoadAsync(ChangedFile file, CancellationToken ct) => Cached("new:" + file.Path, () => LoadCoreAsync(file), ct);

    /// <summary>The version of a file before the PR (every line), for telling what the PR did not introduce. Status Ok only when it could be read as text.</summary>
    public Task<LoadedFile> LoadBaseAsync(string path, CancellationToken ct) => Cached("base:" + path, () => ReadAsync(baseSha, path, null), ct);

    private Task<LoadedFile> Cached(string key, Func<Task<LoadedFile>> make, CancellationToken ct)
    {
        Task<LoadedFile> task;
        lock (_lock)
        {
            if (!_cache.TryGetValue(key, out task!))
            {
                task = Task.Run(make, CancellationToken.None);
                _cache[key] = task;
                _order.Enqueue(key);
                while (_order.Count > CacheSize) _cache.Remove(_order.Dequeue());
            }
        }
        return task.WaitAsync(ct);
    }

    private async Task<LoadedFile> LoadCoreAsync(ChangedFile f)
    {
        if (PathRules.Validate(f.Path) is not null) return Fail(f.Path, LoadStatus.Unreadable, "the file name cannot be read safely");
        var textNamed = FileKinds.LooksLikeText(f.Path);
        // A binary file that nobody takes for text (an image, a library) is not read at all.
        if (f.Binary && !textNamed) return new LoadedFile(f.Path, LoadStatus.Binary, "binary file", [], null, 0);
        var loaded = await ReadAsync(sourceSha, f.Path, f);
        return loaded;
    }

    private async Task<LoadedFile> ReadAsync(string sha, string path, ChangedFile? f)
    {
        if (PathRules.Validate(path) is not null) return Fail(path, LoadStatus.Unreadable, "the file name cannot be read safely");
        var textNamed = FileKinds.LooksLikeText(path);
        var blob = await git.ReadBlobAsync(repoId, sha, path, limits.MaxScanFileBytes, scanToken);
        if (blob.Truncated) return Fail(path, LoadStatus.TooLarge, $"the file is larger than {limits.MaxScanFileBytes / (1024 * 1024.0):0.#} MB");
        if (!blob.Ok) return Fail(path, LoadStatus.Unreadable, "the file could not be read");
        var text = TextDecoder.Decode(blob.Bytes, out var utf16);
        if (text is null) return new LoadedFile(path, LoadStatus.Binary, "binary file", [], null, 0, textNamed);
        var lines = TextDecoder.Lines(text, limits.MaxScanLineChars, out var longLines);
        if (f is null || f.Status == 'A') return new LoadedFile(path, LoadStatus.Ok, "", lines, null, longLines);

        bool[] added;
        if (utf16 || f.Binary)
        {
            // Git cannot diff this file by lines: compare with the decoded version before the PR. A line counts as added when the
            // earlier version has no more unused copies of it. When that version cannot be read, every line counts as added.
            var old = await ReadAsync(baseSha, path, null);
            added = new bool[lines.Length];
            if (old.Status != LoadStatus.Ok) Array.Fill(added, true);
            else
            {
                Dictionary<string, int> left = new(StringComparer.Ordinal);
                foreach (var l in old.Lines) left[l] = left.GetValueOrDefault(l) + 1;
                for (var i = 0; i < lines.Length; i++)
                {
                    if (left.TryGetValue(lines[i], out var c) && c > 0) left[lines[i]] = c - 1;
                    else added[i] = true;
                }
            }
        }
        else
        {
            var ranges = await git.AddedRangesAsync(repoId, baseSha, sourceSha, path, MaxDiffBytes, scanToken);
            if (ranges is null) return Fail(path, LoadStatus.Unreadable, "the change to the file could not be listed (too large)");
            added = new bool[lines.Length];
            foreach (var (start, count) in ranges)
                for (var k = start; k < start + count && k <= lines.Length; k++)
                    if (k >= 1) added[k - 1] = true;
        }
        return new LoadedFile(path, LoadStatus.Ok, "", lines, added, longLines);
    }

    /// <summary>
    /// The added line ranges of a file for anchoring a comment, without reading the file (a lock file can be much larger than the scan limit).
    /// Null when the diff is too large or cannot be produced: the finding is then not anchored. An added file has only added lines.
    /// </summary>
    public async Task<List<(int Start, int Count)>?> AddedRangesAsync(ChangedFile f, CancellationToken ct)
    {
        if (f.Status == 'A') return [(1, int.MaxValue / 2)];
        if (f.Status == 'D' || f.Binary) return null;
        var ranges = await git.AddedRangesAsync(repoId, baseSha, sourceSha, f.Path, MaxDiffBytes, scanToken);
        ct.ThrowIfCancellationRequested();
        return ranges;
    }

    private static LoadedFile Fail(string path, LoadStatus status, string reason) => new(path, status, reason, [], null, 0);
}

/// <summary>Where a scan reads from, for scanners that need more than the changed files (the dependency scanner reads whole commits).</summary>
public sealed record ScanSource(GitService Git, string RepoId, string BaseSha, string SourceSha);

/// <summary>What a scanner gets: the changed files of the whole PR (not only those the AI reviews) and a loader.</summary>
public sealed class ScanInput(IReadOnlyList<ChangedFile> files, ScanFileLoader loader, ScanOptions options, ScanSource? source = null, IReadOnlyList<string>? extraSkipGlobs = null)
{
    /// <summary>Every changed path, deleted files included.</summary>
    public IReadOnlyList<ChangedFile> AllChanged { get; } = files;
    public ScanSource? Source { get; } = source;

    private readonly List<Regex> _skip = [.. options.EffectiveSkipGlobs.Concat(extraSkipGlobs ?? []).Select(FileKinds.Glob)];

    /// <summary>Every added or modified file, in path order, binary ones included (the loader decides what can be read). Deleted files are not in the list.</summary>
    public IReadOnlyList<ChangedFile> Files { get; } = [.. files.Where(f => f.Status != 'D').OrderBy(f => f.Path, StringComparer.Ordinal)];

    /// <summary>The files that existed before the PR and were changed or deleted by it (a rename is a deletion and an addition), in path order.</summary>
    public IReadOnlyList<ChangedFile> Earlier { get; } = [.. files.Where(f => f.Status != 'A').OrderBy(f => f.Path, StringComparer.Ordinal)];

    public ScanFileLoader Loader { get; } = loader;
    public ScanOptions Options { get; } = options;

    /// <summary>Lock files, generated code, minified and vendored files: code, config and size rules leave them alone. Secrets do not.</summary>
    public bool SkippedByRules(string path) => _skip.Any(r => r.IsMatch(path));
}

/// <summary>
/// Limits what one scanner reports for one file, without ever letting a limit hide something that can fail the gate: findings are kept by
/// severity first, then line; high and critical ones are never dropped (more than <see cref="HardLimit"/> of them stops the scan with
/// an error). A file that was cut is "not fully scanned" by that scanner, so findings it did not report stay open.
/// </summary>
public static class FindingCap
{
    public const int HardLimit = 1000;

    public static List<ScannerFinding> Apply(string path, string label, List<ScannerFinding> found, int cap, List<Skipped> skipped, HashSet<string> unscanned)
    {
        if (found.Count <= cap) return found;
        var ordered = found.OrderByDescending(f => Severities.Rank(f.Severity)).ThenBy(f => f.Line).ToList();
        var serious = ordered.Count(f => Severities.Rank(f.Severity) >= Severities.Rank("high"));
        if (serious > HardLimit) throw new ScanFailedException($"the {label} scanner found more than {HardLimit} high or critical problems in one file");
        var keep = ordered.Take(Math.Max(cap, serious)).ToList();
        if (keep.Count == found.Count) return found; // all of them are serious: nothing was cut
        unscanned.Add(path);
        skipped.Add(new Skipped(path, $"not scanned by the {label} scanner: only the {keep.Count} most serious of {found.Count} findings in this file are listed"));
        return keep.OrderBy(f => f.Line).ToList();
    }
}
