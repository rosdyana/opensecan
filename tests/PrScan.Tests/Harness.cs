using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanners;
using PrScan.Scanning;

namespace PrScan.Tests;

public sealed class FakeTime(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;
    public override DateTimeOffset GetUtcNow() => _now;
    public void Advance(TimeSpan t) => _now += t;
}

public sealed class CapturingLogs : ILoggerProvider
{
    public List<string> Lines { get; } = [];
    public ILogger CreateLogger(string categoryName) => new L(this);
    public void Dispose() { }
    public string All() { lock (Lines) return string.Join("\n", Lines); }

    private sealed class L(CapturingLogs p) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (p.Lines) p.Lines.Add(formatter(state, exception) + (exception is null ? "" : "\n" + exception));
        }
    }
}

public sealed class RecordingRunner(IGitRunner inner) : IGitRunner
{
    public List<GitCommand> Commands { get; } = [];
    public Task<GitResult> RunAsync(GitCommand command, CancellationToken ct)
    {
        lock (Commands) Commands.Add(command);
        return inner.RunAsync(command, ct);
    }
}

public sealed class LocalResolver(Func<string> path) : IGitRemoteResolver
{
    public GitRemote Resolve(string project, string repoId) => new(path(), AllowFileProtocol: true);
}

/// <summary>A real git repository in a temp folder that plays the Azure DevOps remote.</summary>
public sealed class GitFixture
{
    public string Work { get; }
    public string GitDir => Path.Combine(Work, ".git");

    public GitFixture(string root)
    {
        Work = Path.Combine(root, "origin");
        Directory.CreateDirectory(Work);
        Run("init", "-q", "-b", "main");
    }

    public string Run(params string[] args)
    {
        var psi = new ProcessStartInfo("git") { WorkingDirectory = Work, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in new[] { "-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false" }) psi.ArgumentList.Add(a);
        foreach (var a in args) psi.ArgumentList.Add(a);
        psi.Environment["GIT_CONFIG_GLOBAL"] = "/dev/null";
        psi.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        using var p = Process.Start(psi)!;
        var o = p.StandardOutput.ReadToEnd();
        var e = p.StandardError.ReadToEnd();
        p.WaitForExit();
        if (p.ExitCode != 0) throw new InvalidOperationException($"git {string.Join(' ', args)} failed: {e}");
        return o.Trim();
    }

    public string Commit(string message, params (string Path, string? Content)[] files)
    {
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(Work, path);
            if (content is null) { File.Delete(full); continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }
        Run("add", "-A");
        Run("commit", "-q", "--allow-empty", "-m", message);
        return Run("rev-parse", "HEAD");
    }

    /// <summary>Like <see cref="Commit"/>, for files that are not UTF-8 text (UTF-16, binary).</summary>
    public string CommitBytes(string message, params (string Path, byte[]? Content)[] files)
    {
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(Work, path);
            if (content is null) { File.Delete(full); continue; }
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllBytes(full, content);
        }
        Run("add", "-A");
        Run("commit", "-q", "--allow-empty", "-m", message);
        return Run("rev-parse", "HEAD");
    }

    public string Rev(string r) => Run("rev-parse", r);

    public const string AppV1 = "using System;\n\nclass App\n{\n    static void Main()\n    {\n        Console.WriteLine(\"hi\");\n    }\n}\n";
    public const string AppV2 = "using System;\n\nclass App\n{\n    static void Main()\n    {\n        Console.WriteLine(\"hi\");\n        var q = \"SELECT * FROM t WHERE id=\" + Console.ReadLine();\n        Run(q);\n    }\n}\n";

    /// <summary>main has app.cs; feature changes app.cs, adds util.cs and a lockfile. Returns (main, feature) shas.</summary>
    public (string Main, string Feature) Standard()
    {
        var main = Commit("base", ("src/app.cs", AppV1), ("README.md", "# readme\n"), ("package-lock.json", "{}\n"));
        Run("checkout", "-q", "-b", "feature");
        var feature = Commit("feature", ("src/app.cs", AppV2), ("src/util.cs", "class Util\n{\n    public static int Two() => 2;\n}\n"), ("package-lock.json", "{\"a\":1}\n"));
        Run("checkout", "-q", "main");
        return (main, feature);
    }
}

public sealed class Harness : IAsyncDisposable
{
    public const string Pat = "SECRET-PAT-VALUE-9f3a1c";
    public string Dir = "";
    public FakeAdo Ado = null!;
    public FakeLlm Llm = null!;
    public GitFixture Git = null!;
    public ServiceProvider Sp = null!;
    public CapturingLogs Logs = new();
    public RecordingRunner Runner = null!;
    public string MainSha = "", FeatureSha = "";

    public T Get<T>() where T : notnull => Sp.GetRequiredService<T>();

    public static async Task<Harness> CreateAsync(Dictionary<string, string?>? extra = null, bool standardRepo = true, TimeProvider? time = null, Action<IServiceCollection>? configure = null, bool builtIn = false)
    {
        ScannerWarmup.Run(); // as the application does at startup: regex construction must not count against a scanner's timeout
        var h = new Harness { Dir = Path.Combine(Path.GetTempPath(), "prscan-test-" + Guid.NewGuid().ToString("N")) };
        Directory.CreateDirectory(h.Dir);
        h.Ado = await FakeAdo.CreateAsync();
        h.Llm = await FakeLlm.CreateAsync();
        h.Git = new GitFixture(h.Dir);
        if (standardRepo)
        {
            (h.MainSha, h.FeatureSha) = h.Git.Standard();
            h.Ado.SourceCommit = h.FeatureSha;
            h.Ado.TargetCommit = h.MainSha;
        }

        Dictionary<string, string?> cfg = new()
        {
            ["PrScan:PublicBaseUrl"] = "https://prscan.test/app",
            ["PrScan:DataDirectory"] = Path.Combine(h.Dir, "data"),
            ["PrScan:Ado:CollectionUrl"] = h.Ado.Url,
            ["PrScan:Ado:Pat"] = Pat,
            ["PrScan:Ado:HookUser"] = "hook",
            ["PrScan:Ado:HookPassword"] = "hook-password-123456",
            ["PrScan:Ado:PollSeconds"] = "0",
            ["PrScan:Ado:RetryBaseDelayMs"] = "1",
            ["PrScan:DefaultProvider"] = "local",
            ["PrScan:Providers:local:Type"] = "OpenAI",
            ["PrScan:Providers:local:BaseUrl"] = h.Llm.BaseUrl,
            ["PrScan:Providers:local:Model"] = "qwen-test",
            ["PrScan:Providers:local:ContextTokens"] = "100000",
            ["PrScan:Providers:local:RequestTimeoutSeconds"] = "10",
        };
        if (extra is not null) foreach (var kv in extra) cfg[kv.Key] = kv.Value;

        var config = new ConfigurationBuilder().AddInMemoryCollection(cfg).Build();
        var s = new ServiceCollection();
        s.AddLogging(b => b.AddProvider(h.Logs).SetMinimumLevel(LogLevel.Debug));
        s.AddPrScan(config);
        // Fake servers are plain http on loopback; the production validator (https only) is exercised in OptionsTests.
        s.RemoveAll<IValidateOptions<PrScanOptions>>();
        s.RemoveAll<IGitRemoteResolver>();
        s.AddSingleton<IGitRemoteResolver>(new LocalResolver(() => h.Git.GitDir));
        s.RemoveAll<IGitRunner>();
        h.Runner = new RecordingRunner(new ProcessGitRunner());
        s.AddSingleton<IGitRunner>(h.Runner);
        if (time is not null) { s.RemoveAll<TimeProvider>(); s.AddSingleton(time); }
        configure?.Invoke(s);
        h.Sp = s.BuildServiceProvider();

        // A short watch interval makes the supersede check race with publishing in every flow test.
        h.Get<ScanProcessor>().WatchInterval = TimeSpan.FromMilliseconds(20);
        await h.Get<Db>().MigrateAsync();
        await h.Get<RepoStore>().UpsertDiscoveredAsync(h.Ado.RepoId, h.Ado.Project, "repo");
        await h.Get<RepoStore>().UpdateSettingsAsync(h.Ado.RepoId, true, null, "high", false);
        // The older tests are about the AI review and use code that the built-in rules would also flag, so they run with the
        // built-in scanners switched off; the built-in tests ask for them with builtIn: true.
        if (!builtIn) await h.Get<RepoStore>().SetBuiltInAsync(h.Ado.RepoId, false, h.Get<IEnumerable<IScanner>>().Select(x => x.Id));
        return h;
    }

    /// <summary>Queues the current PR commit and runs the scan to the end, like the worker would.</summary>
    public async Task<ScanRow> ScanAsync(bool rescan = false)
    {
        var q = Get<ScanQueue>();
        var made = await q.EnqueueAsync(Ado.RepoId, Ado.PrId, Ado.SourceCommit, Ado.TargetRef, Ado.Title, rescan ? "rescan" : "test", rescan);
        Assert.NotNull(made);
        var claimed = await Get<ScanStore>().ClaimNextAsync();
        Assert.NotNull(claimed);
        await Get<ScanProcessor>().RunAsync(claimed!, CancellationToken.None);
        return (await Get<ScanStore>().GetAsync(claimed!.Id))!;
    }

    public Task<List<FindingRow>> Findings() => Get<FindingStore>().ListForPrAsync(Ado.RepoId, Ado.PrId);

    /// <summary>1-based line number of the first line containing text in the feature version of a file.</summary>
    public int LineOf(string file, string contains, string rev = "feature") =>
        Git.Run("show", $"{rev}:{file}").Split('\n').Select((l, i) => (l, i)).First(x => x.l.Contains(contains)).i + 1;

    /// <summary>Adds a commit to the feature branch and points the fake PR at it.</summary>
    public string PushFeature(string message, params (string Path, string? Content)[] files)
    {
        Git.Run("checkout", "-q", "feature");
        var sha = Git.Commit(message, files);
        Git.Run("checkout", "-q", "main");
        Ado.SourceCommit = sha;
        return sha;
    }

    public string PushFeatureBytes(string message, params (string Path, byte[]? Content)[] files)
    {
        Git.Run("checkout", "-q", "feature");
        var sha = Git.CommitBytes(message, files);
        Git.Run("checkout", "-q", "main");
        Ado.SourceCommit = sha;
        return sha;
    }

    public async ValueTask DisposeAsync()
    {
        await Sp.DisposeAsync();
        SqliteConnection.ClearAllPools();
        await Ado.DisposeAsync();
        await Llm.DisposeAsync();
        try { ForceDelete(Dir); } catch { /* temp cleanup is best effort */ }
    }

    private static void ForceDelete(string dir)
    {
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
        Directory.Delete(dir, true);
    }
}
