using System.Text.Json;
using System.Xml;
using PrScan.Git;

namespace PrScan.Dependencies;

public enum ManifestKind
{
    None, PackageLock, YarnLock, PnpmLock, NuGetLock, PoetryLock, UvLock, PipfileLock, Requirements, GoMod, GoSum,
    MsBuild, CentralProps, PackagesConfig, Pom, PackageJson,
}

public static class ManifestCatalog
{
    public static ManifestKind Classify(string path)
    {
        if (string.IsNullOrEmpty(path)) return ManifestKind.None;
        var segments = path.Split('/');
        if (segments.Any(s => s == "node_modules")) return ManifestKind.None;
        var name = segments[^1];
        switch (name)
        {
            case "package-lock.json" or "npm-shrinkwrap.json": return ManifestKind.PackageLock;
            case "yarn.lock": return ManifestKind.YarnLock;
            case "pnpm-lock.yaml": return ManifestKind.PnpmLock;
            case "packages.lock.json": return ManifestKind.NuGetLock;
            case "poetry.lock": return ManifestKind.PoetryLock;
            case "uv.lock": return ManifestKind.UvLock;
            case "Pipfile.lock": return ManifestKind.PipfileLock;
            case "go.mod": return ManifestKind.GoMod;
            case "go.sum": return ManifestKind.GoSum;
            case "Directory.Packages.props": return ManifestKind.CentralProps;
            case "Directory.Build.props" or "Directory.Build.targets": return ManifestKind.MsBuild;
            case "packages.config": return ManifestKind.PackagesConfig;
            case "pom.xml": return ManifestKind.Pom;
            case "package.json": return ManifestKind.PackageJson;
        }
        if (name.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".fsproj", StringComparison.OrdinalIgnoreCase) ||
            name.EndsWith(".vbproj", StringComparison.OrdinalIgnoreCase)) return ManifestKind.MsBuild;
        if (name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) &&
            (name.StartsWith("requirements", StringComparison.OrdinalIgnoreCase) || name.EndsWith("-requirements.txt", StringComparison.OrdinalIgnoreCase) ||
             segments.Length > 1 && segments[^2].Equals("requirements", StringComparison.OrdinalIgnoreCase)))
            return ManifestKind.Requirements;
        return ManifestKind.None;
    }

    public static string? EcosystemOf(ManifestKind k) => k switch
    {
        ManifestKind.PackageLock or ManifestKind.YarnLock or ManifestKind.PnpmLock or ManifestKind.PackageJson => Ecosystems.Npm,
        ManifestKind.NuGetLock or ManifestKind.MsBuild or ManifestKind.CentralProps or ManifestKind.PackagesConfig => Ecosystems.NuGet,
        ManifestKind.PoetryLock or ManifestKind.UvLock or ManifestKind.PipfileLock or ManifestKind.Requirements => Ecosystems.PyPI,
        ManifestKind.GoMod or ManifestKind.GoSum => Ecosystems.Go,
        ManifestKind.Pom => Ecosystems.Maven,
        _ => null,
    };

    /// <summary>Parses one file. Throws on failure; <see cref="PackageSetBuilder"/> turns every exception into a "not checked" item.</summary>
    public static ParseResult Parse(ManifestKind kind, Stream s, string path, ParseLimits? limits = null, CancellationToken ct = default) => kind switch
    {
        ManifestKind.PackageLock => JsonLockParsers.ParsePackageLock(s, path, limits, ct),
        ManifestKind.NuGetLock => JsonLockParsers.ParseNuGetLock(s, path, limits, ct),
        ManifestKind.PipfileLock => JsonLockParsers.ParsePipfileLock(s, path, limits, ct),
        ManifestKind.PackageJson => JsonLockParsers.ParsePackageJson(s, path, limits, ct),
        ManifestKind.YarnLock => TextLockParsers.ParseYarnLock(s, path, limits, ct),
        ManifestKind.PnpmLock => TextLockParsers.ParsePnpmLock(s, path, limits, ct),
        ManifestKind.Requirements => TextLockParsers.ParseRequirements(s, path, limits, ct),
        ManifestKind.GoMod => TextLockParsers.ParseGoMod(s, path, limits, ct),
        ManifestKind.GoSum => TextLockParsers.ParseGoSum(s, path, limits, ct),
        ManifestKind.PoetryLock => TomlLockParsers.ParsePoetryLock(s, path, limits, ct),
        ManifestKind.UvLock => TomlLockParsers.ParseUvLock(s, path, limits, ct),
        ManifestKind.MsBuild or ManifestKind.CentralProps => XmlParsers.ParseMsBuild(s, path, limits, ct),
        ManifestKind.PackagesConfig => XmlParsers.ParsePackagesConfig(s, path, limits, ct),
        ManifestKind.Pom => XmlParsers.ParsePom(s, path, limits, ct),
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    /// <summary>A reason safe to show: it never echoes file content.</summary>
    public static string ReasonFor(Exception e) => e switch
    {
        ParseLimitException l => "limit reached: " + l.Message,
        JsonException => "invalid, truncated or too deeply nested JSON",
        XmlException => "invalid XML (a DTD is prohibited)",
        FormatException f => "unexpected format: " + f.Message,
        InvalidDataException => "invalid data",
        BlobTooLargeException b => $"file is larger than {b.MaxBytes / (1024 * 1024)} MB",
        _ => "could not be read",
    };
}

public sealed class BlobTooLargeException(long maxBytes) : Exception("file too large")
{
    public long MaxBytes { get; } = maxBytes;
}

/// <summary>One file in a commit. <see cref="Id"/> is the git object id when the source knows it: equal ids mean equal content. <see cref="Size"/> is the blob size in bytes when known.</summary>
public sealed record BlobEntry(string Path, string? Id = null, long? Size = null);

/// <summary>Reads file content at one commit as a stream. Implementations must never run a package manager or touch a network.</summary>
public interface IBlobSource
{
    /// <summary>Every file path in the commit, with '/' separators.</summary>
    Task<IReadOnlyList<string>> ListFilesAsync(CancellationToken ct);

    /// <summary>Every file with its blob id and size where the source can tell. The default has no ids, so nothing is shared between paths.</summary>
    async Task<IReadOnlyList<BlobEntry>> ListEntriesAsync(CancellationToken ct) => (await ListFilesAsync(ct)).Select(p => new BlobEntry(p)).ToList();

    /// <summary>Content of one file, or null when it does not exist. Throws <see cref="BlobTooLargeException"/> above <paramref name="maxBytes"/>.</summary>
    Task<Stream?> OpenAsync(string path, long maxBytes, CancellationToken ct);
}

/// <summary>
/// Reads blobs from the bare repository through <see cref="GitService"/>'s safe runner (argument list, timeout, output cap).
/// The runner buffers output, so one blob of up to the size limit is held in memory at a time per concurrent read.
/// </summary>
public sealed class GitBlobSource(GitService git, string repoId, string sha) : IBlobSource
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);
    private const long MaxListBytes = 128L * 1024 * 1024;

    /// <summary>Blobs above this size are read one at a time process-wide: the runner buffers (and copies) them in memory.</summary>
    public const long LargeBlobBytes = 16L * 1024 * 1024;
    private static readonly SemaphoreSlim LargeBlobGate = new(1, 1);

    public async Task<IReadOnlyList<string>> ListFilesAsync(CancellationToken ct)
    {
        CheckSha();
        var r = await git.RunAsync(["--git-dir", git.RepoPath(repoId), "ls-tree", "-r", "-z", "--name-only", "--full-tree", sha], null, TimeSpan.FromMinutes(2), MaxListBytes, null, ct);
        if (r.Truncated) throw new GitException("the file listing is too large");
        if (r.ExitCode != 0) throw new GitException("the file listing failed");
        return r.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries);
    }

    public async Task<IReadOnlyList<BlobEntry>> ListEntriesAsync(CancellationToken ct)
    {
        CheckSha();
        var r = await git.RunAsync(["--git-dir", git.RepoPath(repoId), "ls-tree", "-r", "-z", "-l", "--full-tree", sha, "--"], null, TimeSpan.FromMinutes(2), MaxListBytes, null, ct);
        if (r.Truncated) throw new GitException("the file listing is too large");
        if (r.ExitCode != 0) throw new GitException("the file listing failed");
        List<BlobEntry> list = [];
        foreach (var rec in r.StdoutText.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            // "<mode> SP <type> SP <object> SP <size, padded> TAB <path>"
            var tab = rec.IndexOf('\t');
            if (tab < 0) throw new GitException("git ls-tree gave unexpected output");
            var meta = rec[..tab].Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (meta.Length != 4) throw new GitException("git ls-tree gave unexpected output");
            var path = rec[(tab + 1)..];
            if (meta[1] != "blob") { list.Add(new BlobEntry(path)); continue; } // for example a submodule: no content to share
            if (!PathRules.IsSha(meta[2]) || !long.TryParse(meta[3], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var size))
                throw new GitException("git ls-tree gave unexpected output");
            list.Add(new BlobEntry(path, meta[2].ToLowerInvariant(), size));
        }
        return list;
    }

    public async Task<Stream?> OpenAsync(string path, long maxBytes, CancellationToken ct)
    {
        CheckSha();
        if (PathRules.Validate(path) is not null) throw new ArgumentException("path not allowed", nameof(path));
        var repo = git.RepoPath(repoId);
        var rev = sha + ":" + path;
        var size = await git.RunAsync(["--git-dir", repo, "cat-file", "-s", rev], null, Timeout, 64, null, ct);
        if (size.ExitCode != 0) return null;
        if (!long.TryParse(size.StdoutText.Trim(), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)) throw new GitException("unexpected git output");
        if (n > maxBytes) throw new BlobTooLargeException(maxBytes);

        var gated = n > LargeBlobBytes;
        if (gated) await LargeBlobGate.WaitAsync(ct);
        var handedOver = false;
        try
        {
            var blob = await git.RunAsync(["--git-dir", repo, "cat-file", "blob", rev], null, TimeSpan.FromMinutes(5), maxBytes + 1, null, ct);
            if (blob.Truncated) throw new BlobTooLargeException(maxBytes);
            if (blob.ExitCode != 0) return null;
            Stream stream = new MemoryStream(blob.Stdout, writable: false);
            if (gated)
            {
                stream = new ReleasingStream(stream, LargeBlobGate);
                handedOver = true; // the slot is released when the caller disposes the stream
            }
            return stream;
        }
        finally
        {
            if (gated && !handedOver) LargeBlobGate.Release();
        }
    }

    private sealed class ReleasingStream(Stream inner, SemaphoreSlim gate) : Stream
    {
        private int _released;
        public override bool CanRead => inner.CanRead;
        public override bool CanSeek => inner.CanSeek;
        public override bool CanWrite => false;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => inner.Read(buffer);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) => inner.ReadAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
                if (Interlocked.Exchange(ref _released, 1) == 0) gate.Release();
            }
            base.Dispose(disposing);
        }
    }

    private void CheckSha()
    {
        if (!PathRules.IsSha(sha)) throw new GitException("invalid commit id");
    }
}
