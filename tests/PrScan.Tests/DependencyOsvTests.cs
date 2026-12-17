using System.IO.Compression;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using PrScan.Dependencies;
using PrScan.Options;

namespace PrScan.Tests;

internal static class OsvFixtures
{
    private static readonly System.Collections.Concurrent.ConcurrentBag<string> Made = [];

    static OsvFixtures() =>
        AppDomain.CurrentDomain.ProcessExit += (_, _) =>
        {
            foreach (var d in Made)
                try { Directory.Delete(d, true); } catch (IOException) { /* best effort */ } catch (UnauthorizedAccessException) { /* best effort */ }
        };

    /// <summary>A fresh temp folder, removed when the test process exits.</summary>
    public static string Temp()
    {
        var d = Path.Combine(Path.GetTempPath(), "prscan-osv-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        Made.Add(d);
        return d;
    }

    /// <summary>Same shape as the real NuGet feed: GHSA records with ranges and versions, MAL records with versions only.</summary>
    public const string Ghsa = """
        {"schema_version":"1.9.0","id":"GHSA-223g-8w3x-98wr","published":"2023-06-09T22:40:23Z","modified":"2026-09-10T03:50:02.148005786Z",
         "aliases":["CVE-2023-34230"],"summary":"Snowflake Connector .Net Command Injection","details":"### Issue\nSnowflake was informed",
         "affected":[{"package":{"name":"Snowflake.Data","ecosystem":"NuGet","purl":"pkg:nuget/Snowflake.Data"},
           "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0.18"}]}],"versions":["0.1.0","1.0.0","2.0.17"],
           "database_specific":{"source":"https://github.com/github/advisory-database/x.json"}}],
         "references":[{"type":"WEB","url":"https://example.com/a"}],
         "database_specific":{"cwe_ids":["CWE-77"],"github_reviewed":true,"severity":"HIGH"},
         "severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N"}]}
        """;

    public const string Mal = """
        {"schema_version":"1.7.5","id":"MAL-2026-7451","published":"2026-07-07T11:49:22Z","modified":"2026-07-09T09:33:20.138079017Z",
         "summary":"Malicious code in vspropertypages (NuGet)","details":"\n---\n",
         "affected":[{"package":{"name":"vspropertypages","ecosystem":"NuGet","purl":"pkg:nuget/vspropertypages"},"versions":["99.99.99"]}]}
        """;

    public static string Record(string id, string eco, string name, string introduced = "0", string? fixedIn = "2.0.0", string? severityVector = null, string? dbSeverity = null, string[]? aliases = null, string? withdrawn = null)
    {
        var sb = new StringBuilder();
        sb.Append("{\"id\":\"").Append(id).Append("\",\"modified\":\"2026-01-01T00:00:00Z\"");
        if (aliases is not null) sb.Append(",\"aliases\":[").Append(string.Join(",", aliases.Select(a => "\"" + a + "\""))).Append(']');
        if (withdrawn is not null) sb.Append(",\"withdrawn\":\"").Append(withdrawn).Append('"');
        sb.Append(",\"summary\":\"sum ").Append(id).Append('"');
        sb.Append(",\"affected\":[{\"package\":{\"ecosystem\":\"").Append(eco).Append("\",\"name\":\"").Append(name).Append("\"},\"ranges\":[{\"type\":\"")
          .Append(eco == "Go" || eco == "npm" ? "SEMVER" : "ECOSYSTEM").Append("\",\"events\":[{\"introduced\":\"").Append(introduced).Append("\"}");
        if (fixedIn is not null) sb.Append(",{\"fixed\":\"").Append(fixedIn).Append("\"}");
        sb.Append("]}]}]");
        if (dbSeverity is not null) sb.Append(",\"database_specific\":{\"severity\":\"").Append(dbSeverity).Append("\"}");
        if (severityVector is not null)
        {
            var type = severityVector.StartsWith("CVSS:4", StringComparison.Ordinal) ? "CVSS_V4" : severityVector.StartsWith("CVSS:3", StringComparison.Ordinal) ? "CVSS_V3" : "CVSS_V2";
            sb.Append(",\"severity\":[{\"type\":\"").Append(type).Append("\",\"score\":\"").Append(severityVector).Append("\"}]");
        }
        sb.Append('}');
        return sb.ToString();
    }

    public static string MakeZip(string path, IEnumerable<(string Name, byte[] Data)> entries, CompressionLevel level = CompressionLevel.Optimal)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (File.Exists(path)) File.Delete(path);
        using var fs = new FileStream(path, FileMode.Create);
        using var zip = new ZipArchive(fs, ZipArchiveMode.Create);
        foreach (var (name, data) in entries)
        {
            var e = zip.CreateEntry(name, level);
            using var s = e.Open();
            s.Write(data);
        }
        return path;
    }

    public static IEnumerable<(string, byte[])> Texts(params (string Name, string Text)[] t) => t.Select(x => (x.Name, Encoding.UTF8.GetBytes(x.Text)));

    public static OsvDatabase NewDb(string dir, IOsvArchiveSource src, TimeProvider? time = null, Action<OsvOptions>? configure = null)
    {
        var o = new OsvOptions { Ecosystems = ["NuGet"] };
        configure?.Invoke(o);
        return new OsvDatabase(Path.Combine(dir, "osv"), o, src, time ?? TimeProvider.System, NullLogger<OsvDatabase>.Instance);
    }

    public static string NugetZip(string folder, params (string Name, string Text)[] extra)
    {
        var entries = Texts(("GHSA-223g-8w3x-98wr.json", Ghsa), ("MAL-2026-7451.json", Mal)).Concat(Texts(extra));
        return MakeZip(Path.Combine(folder, "NuGet", "all.zip"), entries);
    }
}

internal sealed class FakeOsvServer : LoopbackServer
{
    public Func<HttpContext, Task>? Handler { get; set; }
    protected override Task HandleAsync(HttpContext ctx, string body) => Handler is null ? Task.CompletedTask : Handler(ctx);
}

public class DependencyOsvTests
{
    [Fact]
    public async Task Imports_a_real_shaped_feed_skipping_withdrawn_malformed_and_foreign_records()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import,
            ("GHSA-gone.json", OsvFixtures.Record("GHSA-gone", "NuGet", "Gone.Pkg", withdrawn: "2024-01-01T00:00:00Z")),
            ("broken.json", "{ not json"),
            ("README.md", "# readme"),
            ("GHSA-npm.json", OsvFixtures.Record("GHSA-npm", "npm", "lodash")));
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import));

        Assert.False(db.GetStatus("NuGet").Present);
        var res = Assert.Single(await db.UpdateAsync(null, CancellationToken.None));
        Assert.Equal(OsvUpdateOutcome.Updated, res.Outcome);
        Assert.Equal(2, res.Stats!.Imported);
        Assert.Equal(1, res.Stats.Withdrawn);
        Assert.Equal(1, res.Stats.Malformed);

        var st = db.GetStatus("NuGet");
        Assert.True(st.Present);
        Assert.Equal(2, st.AdvisoryCount);
        Assert.Equal("folder", st.Source);

        var found = await db.FindAsync("NuGet", ["snowflake.data", "VSPropertyPages", "Gone.Pkg"], CancellationToken.None);
        Assert.True(found.Available);
        var ghsa = Assert.Single(found.ByNameKey["snowflake.data"]);
        Assert.Equal("GHSA-223g-8w3x-98wr", ghsa.Id);
        Assert.Equal(["CVE-2023-34230"], ghsa.Cves);
        Assert.Equal(SeverityLevel.High, ghsa.Severity);
        Assert.True(ghsa.SeverityKnown);
        Assert.Equal(7.3, ghsa.Score);
        var mal = Assert.Single(found.ByNameKey["vspropertypages"]);
        Assert.Equal(SeverityLevel.Critical, mal.Severity); // a malicious package is always critical, with or without feed severity
        Assert.True(mal.SeverityKnown);
        Assert.True(mal.IsMalicious);
        Assert.False(ghsa.IsMalicious);
        Assert.False(found.ByNameKey.ContainsKey("gone.pkg"));
        Assert.Equal(MatchResult.Affected, AdvisoryMatcher.Evaluate(ghsa, "NuGet", "Snowflake.Data", "2.0.17"));
        Assert.Equal(MatchResult.NotAffected, AdvisoryMatcher.Evaluate(ghsa, "NuGet", "Snowflake.Data", "2.0.18"));
        Assert.False(File.Exists(db.PathFor("NuGet") + ".new"));
    }

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", null, SeverityLevel.Critical, true)]
    [InlineData("AV:N/AC:L/Au:N/C:P/I:P/A:P", null, SeverityLevel.High, true)]
    [InlineData(null, "MODERATE", SeverityLevel.Medium, true)]
    [InlineData(null, "LOW", SeverityLevel.Low, true)]
    [InlineData(null, null, SeverityLevel.Medium, false)]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", null, SeverityLevel.Medium, false)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "HIGH", SeverityLevel.High, true)]
    public void Severity_comes_from_cvss_or_the_database_word_else_unknown_medium(string? vector, string? word, SeverityLevel level, bool known)
    {
        var json = OsvFixtures.Record("X-1", "npm", "x", severityVector: vector, dbSeverity: word);
        var p = OsvRecordParser.TryParse(Encoding.UTF8.GetBytes(json), "npm")!;
        Assert.Equal(level, p.Record.Severity);
        Assert.Equal(known, p.Record.SeverityKnown);
    }

    [Fact]
    public async Task A_failed_update_keeps_the_old_database_and_leaves_no_temp_files()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        var time = new FakeTime(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import), time);
        Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(null, CancellationToken.None))[0].Outcome);
        var before = db.GetStatus("NuGet");
        time.Advance(TimeSpan.FromHours(30));

        var zipPath = Path.Combine(import, "NuGet", "all.zip");
        var good = File.ReadAllBytes(zipPath);
        var bad = new (string Label, Action Make)[]
        {
            ("truncated", () => File.WriteAllBytes(zipPath, good[..(good.Length / 2)])),
            ("not a zip", () => File.WriteAllText(zipPath, "hello")),
            ("empty feed", () => OsvFixtures.MakeZip(zipPath, [])),
            ("only malformed", () => OsvFixtures.MakeZip(zipPath, OsvFixtures.Texts(("a.json", "{x")))),
            ("traversal", () => OsvFixtures.MakeZip(zipPath, OsvFixtures.Texts(("../evil.json", OsvFixtures.Record("E-1", "NuGet", "e"))))),
            ("absolute", () => OsvFixtures.MakeZip(zipPath, OsvFixtures.Texts(("/abs.json", OsvFixtures.Record("E-1", "NuGet", "e"))))),
            ("backslash", () => OsvFixtures.MakeZip(zipPath, OsvFixtures.Texts(("..\\evil.json", OsvFixtures.Record("E-1", "NuGet", "e"))))),
            ("drive", () => OsvFixtures.MakeZip(zipPath, OsvFixtures.Texts(("C:evil.json", OsvFixtures.Record("E-1", "NuGet", "e"))))),
        };
        foreach (var (label, make) in bad)
        {
            make();
            var r = Assert.Single(await db.UpdateAsync(null, CancellationToken.None));
            Assert.True(r.Outcome == OsvUpdateOutcome.Failed, label + " should have failed");
            var st = db.GetStatus("NuGet");
            Assert.True(st.Present, label);
            Assert.Equal(before.ImportedAt, st.ImportedAt);
            Assert.Equal(2, st.AdvisoryCount);
            Assert.NotNull(st.LastError);
            Assert.True((await db.FindAsync("NuGet", ["Snowflake.Data"], CancellationToken.None)).ByNameKey.ContainsKey("snowflake.data"), label);
            Assert.Empty(Directory.GetFiles(Path.Combine(root, "osv"), "*.new"));
        }

        File.WriteAllBytes(zipPath, good);
        Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(null, CancellationToken.None))[0].Outcome);
        Assert.True(db.GetStatus("NuGet").ImportedAt > before.ImportedAt);
        Assert.Null(db.GetStatus("NuGet").LastError);
    }

    [Fact]
    public async Task An_archive_that_shrinks_the_database_a_lot_is_refused()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.MakeZip(Path.Combine(import, "NuGet", "all.zip"), OsvFixtures.Texts(Enumerable.Range(0, 200).Select(i => ($"A-{i}.json", OsvFixtures.Record($"A-{i}", "NuGet", "p" + i))).ToArray()));
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import));
        await db.UpdateAsync(null, CancellationToken.None);
        OsvFixtures.MakeZip(Path.Combine(import, "NuGet", "all.zip"), OsvFixtures.Texts(Enumerable.Range(0, 20).Select(i => ($"A-{i}.json", OsvFixtures.Record($"A-{i}", "NuGet", "p" + i))).ToArray()));
        var r = (await db.UpdateAsync(null, CancellationToken.None))[0];
        Assert.Equal(OsvUpdateOutcome.Failed, r.Outcome);
        Assert.Contains("refusing", r.Message);
        Assert.Equal(200, db.GetStatus("NuGet").AdvisoryCount);
    }

    [Fact]
    public void Zip_bomb_and_size_caps()
    {
        var root = OsvFixtures.Temp();
        var zips = Path.Combine(root, "z");
        var now = DateTimeOffset.UtcNow;
        var lim = new OsvLimits(16 * 1024 * 1024, 1024L * 1024 * 1024, 1000);

        // 2 MB of zeros deflates to a few KB: ratio far above the limit. One such entry is skipped and counted...
        var one = OsvFixtures.MakeZip(Path.Combine(zips, "one.zip"), [("big.json", new byte[2 * 1024 * 1024]), ("ok.json", Encoding.UTF8.GetBytes(OsvFixtures.Record("OK-1", "NuGet", "p")))]);
        var s1 = OsvImporter.Import(one, "NuGet", Path.Combine(root, "a0.db"), lim, now, "t", default);
        Assert.Equal((1, 1), (s1.Imported, s1.Oversize));
        // ...a pattern of them is a zip bomb and fails the archive.
        var bomb = OsvFixtures.MakeZip(Path.Combine(zips, "bomb.zip"), Enumerable.Range(0, 12).Select(i => ($"b{i}.json", new byte[2 * 1024 * 1024])));
        var ex = Assert.Throws<OsvException>(() => OsvImporter.Import(bomb, "NuGet", Path.Combine(root, "a.db"), lim, now, "t", default));
        Assert.Contains("zip bomb", ex.Message);

        // An entry above the per-entry cap is skipped and counted, not read.
        var big = OsvFixtures.MakeZip(Path.Combine(zips, "big.zip"), [("big.json", Encoding.UTF8.GetBytes("{\"id\":\"X\"," + new string(' ', 2000) + "}")), ("ok.json", Encoding.UTF8.GetBytes(OsvFixtures.Record("OK-1", "NuGet", "p")))]);
        var stats = OsvImporter.Import(big, "NuGet", Path.Combine(root, "b.db"), lim with { MaxEntryBytes = 1000 }, now, "t", default);
        Assert.Equal((1, 1), (stats.Imported, stats.Oversize));

        // Total expanded size is capped on actual bytes read.
        var many = OsvFixtures.MakeZip(Path.Combine(zips, "many.zip"), Enumerable.Range(0, 50).Select(i => ($"r{i}.json", Encoding.UTF8.GetBytes(OsvFixtures.Record($"R-{i}", "NuGet", "p" + i)))));
        Assert.Throws<OsvException>(() => OsvImporter.Import(many, "NuGet", Path.Combine(root, "c.db"), lim with { MaxTotalBytes = 2000 }, now, "t", default));

        // Entry count cap is checked from the end-of-central-directory record before the directory is loaded.
        var ex2 = Assert.Throws<OsvException>(() => OsvImporter.Import(many, "NuGet", Path.Combine(root, "d.db"), lim with { MaxEntries = 10 }, now, "t", default));
        Assert.Contains("entries", ex2.Message);
    }

    [Fact]
    public void Zip64_archives_with_more_than_65535_entries_are_counted_and_imported()
    {
        var root = OsvFixtures.Temp();
        var entries = Enumerable.Range(0, 66_000).Select(i => i < 100
            ? ($"GHSA-{i}.json", Encoding.UTF8.GetBytes(OsvFixtures.Record($"GHSA-{i}", "npm", "pkg-" + i)))
            : ($"foreign-{i}.json", Encoding.UTF8.GetBytes("{\"id\":\"X-" + i + "\"}")));
        var zip = OsvFixtures.MakeZip(Path.Combine(root, "big.zip"), entries, CompressionLevel.NoCompression);

        // The zip64 end-of-central-directory locator must be present, so the zip64 branch really runs.
        var bytes = File.ReadAllBytes(zip);
        Assert.True(bytes.AsSpan().IndexOf(new byte[] { 0x50, 0x4b, 0x06, 0x07 }) > 0, "the test archive has no zip64 locator");
        using (var fs = File.OpenRead(zip)) Assert.Equal(66_000, OsvImporter.ReadEntryCount(fs));

        var limits = OsvLimits.From(new OsvOptions());
        var stats = OsvImporter.Import(zip, "npm", Path.Combine(root, "z.db"), limits, DateTimeOffset.UtcNow, "t", default);
        Assert.Equal(100, stats.Imported);
        var ex = Assert.Throws<OsvException>(() => OsvImporter.Import(zip, "npm", Path.Combine(root, "z2.db"), limits with { MaxEntries = 65_000 }, DateTimeOffset.UtcNow, "t", default));
        Assert.Contains("66,000", ex.Message, StringComparison.Ordinal);
    }

    private sealed class PerEcosystemSource(string folder) : IOsvArchiveSource
    {
        public Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct) =>
            ecosystem == "npm" ? throw new UnauthorizedAccessException("denied") : new OsvFolderSource(folder).FetchAsync(ecosystem, tempDirectory, ct);
    }

    [Fact]
    public async Task An_unexpected_error_in_one_ecosystem_does_not_stop_the_others()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        using var db = OsvFixtures.NewDb(root, new PerEcosystemSource(import), configure: o => o.Ecosystems = ["npm", "NuGet"]);
        var results = await db.UpdateAsync(null, CancellationToken.None);
        Assert.Equal([OsvUpdateOutcome.Failed, OsvUpdateOutcome.Updated], results.Select(r => r.Outcome));
        Assert.DoesNotContain("denied", results[0].Message, StringComparison.Ordinal);
        Assert.True(db.GetStatus("NuGet").Present);
        Assert.False(db.GetStatus("npm").Present);
    }

    [Fact]
    public void Large_import_stays_bounded_in_memory()
    {
        var root = OsvFixtures.Temp();
        var zip = OsvFixtures.MakeZip(Path.Combine(root, "n.zip"), Enumerable.Range(0, 20_000).Select(i =>
            ($"GHSA-{i:00000}.json", Encoding.UTF8.GetBytes(OsvFixtures.Record($"GHSA-{i:00000}", "npm", "pkg-" + (i % 5000), severityVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")))));
        GC.Collect();
        var before = GC.GetTotalMemory(true);
        var stats = OsvImporter.Import(zip, "npm", Path.Combine(root, "n.db"), OsvLimits.From(new OsvOptions()), DateTimeOffset.UtcNow, "t", default);
        GC.Collect();
        var after = GC.GetTotalMemory(true);
        Assert.Equal(20_000, stats.Imported);
        Assert.True(after - before < 256L * 1024 * 1024,  $"managed heap grew by {(after - before) / 1024 / 1024} MB");
        OsvImporter.Validate(Path.Combine(root, "n.db"), "npm", 20_000);
    }

    [Fact]
    public async Task Status_reports_age_and_stale_after_seven_days()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        var time = new FakeTime(new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import), time);
        await db.UpdateAsync(null, CancellationToken.None);
        time.Advance(TimeSpan.FromDays(6));
        Assert.False(db.GetStatus("NuGet").Stale);
        Assert.Equal(TimeSpan.FromDays(6), db.GetStatus("NuGet").Age);
        time.Advance(TimeSpan.FromDays(1.5));
        Assert.True(db.GetStatus("NuGet").Stale);
        Assert.False(db.GetStatus("npm").Present);
        Assert.Null(db.GetStatus("npm").Age);
    }

    [Fact]
    public async Task Only_older_than_skips_fresh_databases()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        var time = new FakeTime(DateTimeOffset.UtcNow);
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import), time);
        await db.UpdateAsync(null, CancellationToken.None);
        time.Advance(TimeSpan.FromHours(2));
        Assert.Equal(OsvUpdateOutcome.SkippedFresh, (await db.UpdateAsync(TimeSpan.FromHours(24), CancellationToken.None))[0].Outcome);
        time.Advance(TimeSpan.FromHours(23));
        Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(TimeSpan.FromHours(24), CancellationToken.None))[0].Outcome);
    }

    private sealed class SlowSource(TaskCompletionSource gate, string zip) : IOsvArchiveSource
    {
        public int Calls;
        public async Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            await gate.Task;
            return new OsvArchive(zip, false, "test");
        }
    }

    [Fact]
    public async Task Updates_never_run_in_parallel_with_themselves()
    {
        var root = OsvFixtures.Temp();
        var zip = OsvFixtures.NugetZip(Path.Combine(root, "import"));
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var src = new SlowSource(gate, zip);
        using var db = OsvFixtures.NewDb(root, src);
        var first = db.UpdateAsync(null, CancellationToken.None);
        await Task.Delay(100);
        var second = await db.UpdateAsync(null, CancellationToken.None);
        Assert.Equal(OsvUpdateOutcome.AlreadyRunning, second[0].Outcome);
        gate.SetResult();
        Assert.Equal(OsvUpdateOutcome.Updated, (await first)[0].Outcome);
        Assert.Equal(1, src.Calls);
    }

    [Fact]
    public async Task Readers_keep_working_while_the_file_is_swapped()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import));
        await db.UpdateAsync(null, CancellationToken.None);
        using var stop = new CancellationTokenSource();
        var failures = 0;
        var reader = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                var r = await db.FindAsync("NuGet", ["Snowflake.Data"], CancellationToken.None);
                if (!r.Available || !r.ByNameKey.ContainsKey("snowflake.data")) Interlocked.Increment(ref failures);
            }
        });
        for (var i = 0; i < 5; i++) Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(null, CancellationToken.None))[0].Outcome);
        await stop.CancelAsync();
        await reader;
        Assert.Equal(0, failures);
    }

    // ---- download ----
    private static byte[] ZipBytes(string dir)
    {
        var p = OsvFixtures.NugetZip(dir);
        return File.ReadAllBytes(p);
    }

    [Fact]
    public async Task Downloads_from_a_fake_server_with_plain_requests_and_cleans_up()
    {
        var root = OsvFixtures.Temp();
        var bytes = ZipBytes(Path.Combine(root, "src"));
        await using var server = await new FakeOsvServer
        {
            Handler = async ctx => { ctx.Response.ContentType = "application/zip"; await ctx.Response.Body.WriteAsync(bytes); },
        }.StartAsync<FakeOsvServer>();

        using var http = new OsvHttpSource(new OsvOptions { BaseUrl = server.Url }, allowLoopbackHttp: true);
        using var db = OsvFixtures.NewDb(root, http, configure: o => o.BaseUrl = server.Url);
        var r = Assert.Single(await db.UpdateAsync(null, CancellationToken.None));
        Assert.Equal(OsvUpdateOutcome.Updated, r.Outcome);
        Assert.Equal("download", db.GetStatus("NuGet").Source);

        var req = Assert.Single(server.Snapshot());
        Assert.Equal("GET", req.Method);
        Assert.Equal("/NuGet/all.zip", req.Path);
        Assert.True(string.IsNullOrEmpty(req.Auth));
        Assert.Empty(Directory.GetFiles(Path.Combine(root, "osv", "tmp")));
    }

    [Fact]
    public async Task Plain_http_is_refused_without_the_loopback_seam_and_non_https_config_fails_validation()
    {
        using var http = new OsvHttpSource(new OsvOptions { BaseUrl = "http://127.0.0.1:1" });
        await Assert.ThrowsAsync<OsvException>(() => http.FetchAsync("NuGet", Path.Combine(OsvFixtures.Temp(), "t"), CancellationToken.None));

        var o = new PrScanOptions { Osv = new OsvOptions { BaseUrl = "http://example.com" } };
        var v = new PrScanOptionsValidator().Validate(null, o);
        Assert.Contains(v.Failures!, f => f.Contains("PrScan:Osv:BaseUrl", StringComparison.Ordinal));
        Assert.Empty(new PrScanOptionsValidator().Validate(null, Valid()).Failures ?? []);
        Assert.Contains(new PrScanOptionsValidator().Validate(null, WithOsv(x => x.Ecosystems = ["Debian"])).Failures!, f => f.Contains("Ecosystems", StringComparison.Ordinal));
    }

    private static PrScanOptions Valid()
    {
        var o = new PrScanOptions
        {
            PublicBaseUrl = "https://prscan.example.com", DataDirectory = Path.GetTempPath(), DefaultProvider = "p",
            Ado = { CollectionUrl = "https://ado.example.com/c", Pat = "x", HookUser = "u", HookPassword = new string('p', 16) },
        };
        o.Providers["p"] = new ProviderOptions { Type = "OpenAI", BaseUrl = "https://llm.example.com/v1", Model = "m" };
        return o;
    }

    private static PrScanOptions WithOsv(Action<OsvOptions> f)
    {
        var o = Valid();
        f(o.Osv);
        return o;
    }

    [Fact]
    public async Task Redirects_to_another_host_are_refused_and_same_host_ones_followed()
    {
        var root = OsvFixtures.Temp();
        var bytes = ZipBytes(Path.Combine(root, "src"));
        await using var server = await new FakeOsvServer().StartAsync<FakeOsvServer>();
        var otherHost = server.Url.Replace("127.0.0.1", "localhost", StringComparison.Ordinal);
        server.Handler = async ctx =>
        {
            if (ctx.Request.Path == "/NuGet/all.zip") { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = otherHost + "/elsewhere.zip"; return; }
            await ctx.Response.Body.WriteAsync(bytes);
        };
        using var http = new OsvHttpSource(new OsvOptions { BaseUrl = server.Url }, allowLoopbackHttp: true);
        var ex = await Assert.ThrowsAsync<OsvException>(() => http.FetchAsync("NuGet", Path.Combine(root, "t"), CancellationToken.None));
        Assert.Contains("another host", ex.Message);
        Assert.Single(server.Snapshot()); // the redirect target was never contacted

        server.Handler = async ctx =>
        {
            if (ctx.Request.Path == "/NuGet/all.zip") { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = "/moved/all.zip"; return; }
            await ctx.Response.Body.WriteAsync(bytes);
        };
        var a = await http.FetchAsync("NuGet", Path.Combine(root, "t"), CancellationToken.None);
        Assert.True(new FileInfo(a.Path).Length == bytes.Length);

        server.Handler = ctx => { ctx.Response.StatusCode = 302; ctx.Response.Headers.Location = "/NuGet/all.zip"; return Task.CompletedTask; };
        await Assert.ThrowsAsync<OsvException>(() => http.FetchAsync("NuGet", Path.Combine(root, "t"), CancellationToken.None)); // redirect loop
    }

    [Fact]
    public async Task Download_size_limit_errors_and_http_errors_keep_the_old_database()
    {
        var root = OsvFixtures.Temp();
        var bytes = ZipBytes(Path.Combine(root, "src"));
        await using var server = await new FakeOsvServer().StartAsync<FakeOsvServer>();
        server.Handler = async ctx => await ctx.Response.Body.WriteAsync(bytes);
        using var http = new OsvHttpSource(new OsvOptions { BaseUrl = server.Url }, allowLoopbackHttp: true);
        using var db = OsvFixtures.NewDb(root, http, configure: o => o.BaseUrl = server.Url);
        Assert.Equal(OsvUpdateOutcome.Updated, (await db.UpdateAsync(null, CancellationToken.None))[0].Outcome);
        var before = db.GetStatus("NuGet").ImportedAt;

        // 2 MB streamed without Content-Length against a 1 MB cap.
        var noise = new byte[2 * 1024 * 1024];
        new Random(1).NextBytes(noise);
        server.Handler = async ctx => { await ctx.Response.Body.WriteAsync(noise); };
        var tiny = new OsvOptions { BaseUrl = server.Url, MaxDownloadMegabytes = 1 };
        using var capped = new OsvHttpSource(tiny, allowLoopbackHttp: true);
        var ex = await Assert.ThrowsAsync<OsvException>(() => capped.FetchAsync("NuGet", Path.Combine(root, "t"), CancellationToken.None));
        Assert.Contains("larger", ex.Message);
        Assert.False(File.Exists(Path.Combine(root, "t", "NuGet.zip")));

        server.Handler = ctx => { ctx.Response.StatusCode = 503; return Task.CompletedTask; };
        var r = (await db.UpdateAsync(null, CancellationToken.None))[0];
        Assert.Equal(OsvUpdateOutcome.Failed, r.Outcome);
        Assert.Contains("503", r.Message);
        Assert.Equal(before, db.GetStatus("NuGet").ImportedAt);
    }

    [Fact]
    public async Task Folder_source_finds_archives_and_reports_a_missing_one()
    {
        var import = OsvFixtures.Temp();
        await Assert.ThrowsAsync<OsvException>(() => new OsvFolderSource(import).FetchAsync("NuGet", "", CancellationToken.None));
        OsvFixtures.MakeZip(Path.Combine(import, "nuget.zip"), OsvFixtures.Texts(("a.json", "{}")));
        Assert.EndsWith("nuget.zip", (await new OsvFolderSource(import).FetchAsync("NuGet", "", CancellationToken.None)).Path, StringComparison.OrdinalIgnoreCase);
        await Assert.ThrowsAsync<OsvException>(() => new OsvFolderSource(import).FetchAsync("../etc", "", CancellationToken.None));
    }

    // ---- hosted job ----
    private sealed class BoomSource : IOsvArchiveSource
    {
        public int Calls;
        public Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            throw new InvalidOperationException("boom");
        }
    }

    [Fact]
    public async Task The_hosted_job_survives_errors_and_stops_cleanly()
    {
        var root = OsvFixtures.Temp();
        var src = new BoomSource();
        using var db = OsvFixtures.NewDb(root, src);
        var opts = Microsoft.Extensions.Options.Options.Create(new PrScanOptions { Osv = new OsvOptions { Enabled = true, JitterMinutes = 0, RefreshHours = 1, Ecosystems = ["NuGet"] } });
        using var svc = new OsvUpdateService(db, opts, TimeProvider.System, NullLogger<OsvUpdateService>.Instance);
        await svc.StartAsync(CancellationToken.None);
        for (var i = 0; i < 100 && src.Calls == 0; i++) await Task.Delay(50);
        Assert.Equal(1, src.Calls);
        await Task.Delay(100);
        Assert.False(svc.ExecuteTask!.IsFaulted);
        await svc.StopAsync(CancellationToken.None);
        Assert.True(svc.ExecuteTask.IsCompletedSuccessfully);

        var off = new OsvUpdateService(db, Microsoft.Extensions.Options.Options.Create(new PrScanOptions()), TimeProvider.System, NullLogger<OsvUpdateService>.Instance);
        await off.StartAsync(CancellationToken.None);
        await off.StopAsync(CancellationToken.None);
        Assert.Equal(1, src.Calls); // disabled: no refresh
        off.Dispose();
    }

    [Fact]
    public async Task The_hosted_job_refreshes_a_database_from_a_local_folder()
    {
        var root = OsvFixtures.Temp();
        var import = Path.Combine(root, "import");
        OsvFixtures.NugetZip(import);
        using var db = OsvFixtures.NewDb(root, new OsvFolderSource(import));
        var opts = Microsoft.Extensions.Options.Options.Create(new PrScanOptions { Osv = new OsvOptions { Enabled = true, JitterMinutes = 0, RefreshHours = 24, Ecosystems = ["NuGet"] } });
        using var svc = new OsvUpdateService(db, opts, TimeProvider.System, NullLogger<OsvUpdateService>.Instance);
        await svc.StartAsync(CancellationToken.None);
        for (var i = 0; i < 100 && !db.GetStatus("NuGet").Present; i++) await Task.Delay(50);
        Assert.True(db.GetStatus("NuGet").Present);
        await svc.StopAsync(CancellationToken.None);
    }

    [Fact]
    public void Dependency_scanning_is_registered_and_the_refresh_job_is_off_by_default()
    {
        Assert.False(new OsvOptions().Enabled);
        var s = new Microsoft.Extensions.DependencyInjection.ServiceCollection();
        s.AddDependencyScanning();
        Assert.Contains(s, d => d.ServiceType == typeof(DependencyScanService));
        Assert.Contains(s, d => d.ServiceType == typeof(IAdvisorySource));
    }
}
