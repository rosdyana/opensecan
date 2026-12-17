using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Dependencies;
using PrScan.Git;
using PrScan.Options;
using PrScan.Scanning;

namespace PrScan;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddPrScan(this IServiceCollection s, IConfiguration config)
    {
        s.AddSingleton<IValidateOptions<PrScanOptions>, PrScanOptionsValidator>();
        s.AddOptions<PrScanOptions>().Bind(config.GetSection(PrScanOptions.Section)).ValidateOnStart();
        s.AddHostedService<DatabaseMigrationService>();

        s.AddSingleton(TimeProvider.System);
        s.AddSingleton<Db>();
        s.AddSingleton<RepoStore>();
        s.AddSingleton<ScanStore>();
        s.AddSingleton<FindingStore>();
        s.AddSingleton<AuditStore>();

        s.AddSingleton<IAdoClient>(sp =>
        {
            var o = sp.GetRequiredService<IOptions<PrScanOptions>>();
            return new AdoClient(AdoClient.CreateHttpClient(o.Value.Ado), o);
        });
        s.AddSingleton<IGitRunner, ProcessGitRunner>();
        s.AddSingleton<IGitRemoteResolver>(sp => new AdoGitRemoteResolver(sp.GetRequiredService<IOptions<PrScanOptions>>().Value.Ado.CollectionUrl));
        s.AddSingleton<GitService>();
        s.AddSingleton<IProviderRegistry, ProviderRegistry>();

        s.AddSingleton<Reviewer>();
        s.AddSingleton<EarlierChecker>();
        s.AddSingleton<IncrementalPlanner>();
        s.AddSingleton<BotIdentity>();
        s.AddSingleton<ThreadSync>();
        s.AddSingleton<ScanPublisher>();
        s.AddSingleton<ScanProcessor>();
        s.AddSingleton<ScanQueue>();
        s.AddSingleton<GateRefresher>();
        s.AddSingleton<PrIntake>();
        s.AddSingleton<PrPoller>();
        s.AddSingleton<RetentionCleanup>();
        s.AddSingleton<HealthService>();
        s.AddSingleton<WorkerLock>();
        s.AddSingleton<WorkerStatus>();

        s.AddHostedService<StartupWarnings>();
        s.AddHostedService<ScanWorker>();
        s.AddHostedService<PollerService>();
        s.AddHostedService<RetentionService>();
        s.AddDependencyScanning();
        return s;
    }
}

public sealed class DatabaseMigrationService(Db db) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken) => db.MigrateAsync(cancellationToken);
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}

public sealed class StartupWarnings(IOptions<PrScanOptions> options, ILogger<StartupWarnings> log) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        foreach (var (name, p) in options.Value.Providers)
            if (p.BaseUrl?.StartsWith("http://", StringComparison.OrdinalIgnoreCase) == true)
                log.LogWarning("Provider {Name} uses plain http: code and the API key travel unencrypted on this network", name);
        return Task.CompletedTask;
    }
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
