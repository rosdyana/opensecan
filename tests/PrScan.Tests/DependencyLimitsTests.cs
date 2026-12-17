using System.Diagnostics;
using System.Text;
using PrScan.Dependencies;

namespace PrScan.Tests;

/// <summary>Per-commit caps, blob sharing, cancellation and the other limits a hostile pull request could push on.</summary>
public class DependencyLimitsTests
{
    /// <summary>Files with git-style ids (equal content, equal id) that counts how often a path is opened.</summary>
    private sealed class IdSource(Dictionary<string, string> files) : IBlobSource
    {
        public int Opens;
        public Task<IReadOnlyList<string>> ListFilesAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<string>>([.. files.Keys]);
        public Task<IReadOnlyList<BlobEntry>> ListEntriesAsync(CancellationToken ct) =>
            Task.FromResult<IReadOnlyList<BlobEntry>>([.. files.Select(kv => new BlobEntry(kv.Key, Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(kv.Value))).ToLowerInvariant(), Encoding.UTF8.GetByteCount(kv.Value)))]);
        public Task<Stream?> OpenAsync(string path, long maxBytes, CancellationToken ct)
        {
            Interlocked.Increment(ref Opens);
            return Task.FromResult<Stream?>(files.TryGetValue(path, out var t) ? new MemoryStream(Encoding.UTF8.GetBytes(t)) : null);
        }
    }

    private static string Lock(int packages, string prefix = "p") =>
        "{\"lockfileVersion\":3,\"packages\":{" + string.Join(",", Enumerable.Range(0, packages).Select(i => $"\"node_modules/{prefix}{i}\":{{\"version\":\"1.0.{i}\"}}")) + "}}";

    [Fact]
    public async Task The_same_blob_under_many_paths_is_read_and_parsed_once_and_every_location_is_reported()
    {
        var content = Lock(3);
        var files = Enumerable.Range(0, 50).ToDictionary(i => $"d{i:D2}/package-lock.json", _ => content);
        var src = new IdSource(files);
        var set = await new PackageSetBuilder().BuildAsync(src, CancellationToken.None);
        Assert.Equal(1, src.Opens);
        Assert.Equal(150, set.Packages.Count);
        Assert.Equal(50, set.Packages.Select(p => p.File).Distinct().Count());
        Assert.All(set.Packages, p => Assert.StartsWith("d", p.File, StringComparison.Ordinal));
        Assert.Empty(set.NotChecked);
    }

    [Fact]
    public async Task Different_content_is_still_parsed_separately()
    {
        var src = new IdSource(new() { ["a/package-lock.json"] = Lock(1, "a"), ["b/package-lock.json"] = Lock(1, "b") });
        var set = await new PackageSetBuilder().BuildAsync(src, CancellationToken.None);
        Assert.Equal(2, src.Opens);
        Assert.Equal(["a0", "b0"], set.Packages.Select(p => p.Name).Order().ToArray());
    }

    [Fact]
    public async Task Relocated_not_checked_items_name_the_right_file()
    {
        var bad = "{\"lockfileVersion\":3,\"packages\":{\"node_modules/x\":{\"version\":\"git+https://example.invalid/x.git\"}}}";
        var set = await new PackageSetBuilder().BuildAsync(new IdSource(new() { ["a/package-lock.json"] = bad, ["b/package-lock.json"] = bad }), CancellationToken.None);
        Assert.Contains(set.NotChecked, n => n.File == "a/package-lock.json" && n.Package == "x");
        Assert.Contains(set.NotChecked, n => n.File == "b/package-lock.json" && n.Package == "x");
    }

    [Fact]
    public async Task Passing_the_total_package_cap_says_so_and_does_not_pass_quietly()
    {
        var files = new Dictionary<string, string> { ["a/package-lock.json"] = Lock(4, "a"), ["b/package-lock.json"] = Lock(4, "b"), ["c/package-lock.json"] = Lock(4, "c") };
        var set = await new PackageSetBuilder(new ParseLimits { MaxTotalEntries = 9 }, parallel: 1).BuildAsync(new IdSource(files), CancellationToken.None);
        Assert.Equal(8, set.Packages.Count);
        var item = Assert.Single(set.NotChecked);
        Assert.Equal("(repository)", item.File); // the scanner turns this into a warning and keeps findings open
        Assert.Contains("1 manifest files were not read", item.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_blob_under_many_paths_counts_its_packages_at_every_path_toward_the_cap()
    {
        var content = Lock(5);
        var files = Enumerable.Range(0, 100).ToDictionary(i => $"d{i:D3}/package-lock.json", _ => content);
        var set = await new PackageSetBuilder(new ParseLimits { MaxTotalEntries = 20 }).BuildAsync(new IdSource(files), CancellationToken.None);
        Assert.Equal(20, set.Packages.Count);
        Assert.Contains(set.NotChecked, n => n.File == "(repository)" && n.Reason.Contains("96 manifest files were not read", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Passing_the_total_byte_cap_stops_reading_and_says_so()
    {
        var files = new Dictionary<string, string> { ["a/package-lock.json"] = Lock(20, "a"), ["b/package-lock.json"] = Lock(20, "b"), ["c/package-lock.json"] = Lock(20, "c") };
        var src = new IdSource(files);
        var oneSize = Encoding.UTF8.GetByteCount(files["a/package-lock.json"]);
        var set = await new PackageSetBuilder(new ParseLimits { MaxTotalBytes = oneSize * 2 + 10 }, parallel: 1).BuildAsync(src, CancellationToken.None);
        Assert.Equal(2, src.Opens);
        Assert.Equal(40, set.Packages.Count);
        Assert.Contains(set.NotChecked, n => n.File == "(repository)" && n.Reason.Contains("1 manifest files were not read", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Under_the_caps_nothing_is_reported()
    {
        var set = await new PackageSetBuilder(new ParseLimits { MaxTotalBytes = 1_000_000, MaxTotalEntries = 1000 }).BuildAsync(new IdSource(new() { ["a/package-lock.json"] = Lock(3) }), CancellationToken.None);
        Assert.Equal(3, set.Packages.Count);
        Assert.Empty(set.NotChecked);
    }

    [Fact]
    public async Task A_cap_on_a_commit_reaches_the_report_as_not_checked()
    {
        var files = new Dictionary<string, string> { ["a/package-lock.json"] = Lock(4, "a"), ["b/package-lock.json"] = Lock(4, "b") };
        var svc = new DependencyScanService(new PackageSetBuilder(new ParseLimits { MaxTotalEntries = 5 }, parallel: 1), new DependencyAnalyzer(new FakeAdvisories()));
        var rep = await svc.ScanAsync(new IdSource(new()), new IdSource(files), CancellationToken.None);
        Assert.Contains(rep.NotChecked, n => n.File == "(repository)"); // DependencyScanner: warning + KeepOpen for this item
    }

    [Fact]
    public async Task A_cancelled_token_stops_the_parse()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => new PackageSetBuilder().BuildAsync(new IdSource(new() { ["a/package-lock.json"] = Lock(3) }), cts.Token));
        Assert.ThrowsAny<OperationCanceledException>(() => TextLockParsers.ParseGoSum(new MemoryStream(Encoding.UTF8.GetBytes("a v1.0.0 h1:x\n")), "go.sum", null, cts.Token));
    }

    [Fact]
    public void A_long_multi_line_toml_array_of_empty_lines_hits_the_value_limit_quickly()
    {
        var sb = new StringBuilder("[[package]]\nname = \"a\"\nversion = \"1.0\"\nfiles = [\n");
        for (var i = 0; i < 262_144 + 10; i++) sb.Append('\n');
        sb.Append("]\n");
        var clock = Stopwatch.StartNew();
        var ex = Assert.Throws<ParseLimitException>(() => TomlLockParsers.ParsePoetryLock(new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString())), "poetry.lock"));
        Assert.Contains("longer than the allowed maximum", ex.Message, StringComparison.Ordinal);
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(3), $"took {clock.Elapsed}");
    }

    [Fact]
    public void A_toml_array_just_inside_the_limit_still_parses()
    {
        var sb = new StringBuilder("[[package]]\nname = \"a\"\nversion = \"1.0\"\nfiles = [\n");
        for (var i = 0; i < 1000; i++) sb.Append("  \"x\",\n");
        sb.Append("]\n");
        var r = TomlLockParsers.ParsePoetryLock(new MemoryStream(Encoding.UTF8.GetBytes(sb.ToString())), "poetry.lock");
        Assert.Single(r.Packages);
    }

    [Theory]
    [InlineData("١.٢.٣")]
    [InlineData("v١.٢.٣")]
    public void Versions_with_non_ascii_digits_are_not_parsed(string v)
    {
        Assert.False(VersionSchemes.SemVer.TryCompare(v, "1.2.3", out _));
        Assert.False(VersionSchemes.SemVer.TryCompare("1.2.3", v, out _));
        Assert.False(VersionSchemes.NuGet.TryCompare(v, "1.2.3", out _));
        Assert.False(VersionSchemes.Pep440.TryCompare(v, "1.2.3", out _));
        Assert.True(VersionSchemes.SemVer.TryCompare("1.2.3", "1.2.4", out var c) && c < 0);
    }
}
