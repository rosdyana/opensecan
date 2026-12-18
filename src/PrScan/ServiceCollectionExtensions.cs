using Microsoft.Extensions.Options;
using PrScan.Ado;
using PrScan.Ai;
using PrScan.Data;
using PrScan.Dependencies;
using PrScan.Git;
using PrScan.Notifications;
using PrScan.Options;
using PrScan.Scanners;
using PrScan.Scanning;
using PrScan.Setup;

namespace PrScan;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddPrScan(this IServiceCollection s, IConfiguration config)
    {
        s.AddSingleton<IValidateOptions<PrScanOptions>, PrScanOptionsValidator>();
        s.AddOptions<PrScanOptions>().Bind(config.GetSection(PrScanOptions.Section)).ValidateOnStart();
        s.AddHostedService<DatabaseMigrationService>();

        // Setup wizard: settings store, setup mode, the one-time code and the users table.
        s.AddMemoryCache();
        s.AddSingleton<UserStore>();
        s.AddSingleton<SetupState>();
        s.AddSingleton<SetupCode>();
        s.AddSingleton<SetupAttempts>();
        s.AddSingleton<SetupProof>();
        s.AddSingleton<IAppRestarter, HostAppRestarter>();
        s.AddSingleton<ISetupProbes, PrScan.Setup.Probes.SetupProbes>();
        s.AddSingleton<SettingsStore>();
        s.AddSingleton<SettingsEditor>();
        s.AddHostedService<SetupCodeService>(); // after the migration service: it asks the users table

        s.AddSingleton(TimeProvider.System);
        s.AddSingleton<Db>();
        s.AddSingleton<RepoStore>();
        s.AddSingleton<ScanStore>();
        s.AddSingleton<FindingStore>();
        s.AddSingleton<TrendStore>();
        s.AddSingleton<AuditStore>();
        s.AddSingleton<FalsePositiveStore>();
        s.AddSingleton<AskStore>();
        s.AddSingleton<AccessTokenStore>();

        s.AddSingleton<IAdoClient>(sp =>
        {
            var o = sp.GetRequiredService<IOptions<PrScanOptions>>();
            // Before the wizard has an Azure DevOps address, build a client that can only fail (no host answers on .invalid).
            if (o.Value.Ado.CollectionUrl.Length == 0)
            {
                var placeholder = Microsoft.Extensions.Options.Options.Create(new PrScanOptions { Ado = new AdoOptions { CollectionUrl = "https://azure-devops-not-configured.invalid/" } });
                return new AdoClient(AdoClient.CreateHttpClient(placeholder.Value.Ado), placeholder);
            }
            return new AdoClient(AdoClient.CreateHttpClient(o.Value.Ado), o);
        });
        s.AddSingleton<IGitRunner, ProcessGitRunner>();
        s.AddSingleton<IGitRemoteResolver>(sp => new AdoGitRemoteResolver(sp.GetRequiredService<IOptions<PrScanOptions>>().Value.Ado.CollectionUrl));
        s.AddSingleton<GitService>();
        s.AddSingleton<IProviderRegistry, ProviderRegistry>();

        // Built-in scanners (no AI). The rule files are validated when the application starts.
        s.AddSingleton<RuleCatalog>();
        s.AddSingleton<ScannerKey>();
        s.AddSingleton<IScanner, SecretsScanner>();
        s.AddSingleton<IScanner>(sp => new RuleScanner(sp.GetRequiredService<RuleCatalog>(), "code", "code rules"));
        s.AddSingleton<IScanner>(sp => new RuleScanner(sp.GetRequiredService<RuleCatalog>(), "config", "config rules"));
        s.AddSingleton<IScanner, SizeScanner>();
        s.AddSingleton<IScanner, DependencyScanner>();
        s.AddSingleton<IScanner, QualityScanner>();
        s.AddSingleton<ScannerRunner>();
        s.AddHostedService<RuleCatalogCheck>();

        s.AddSingleton<Reviewer>();
        s.AddSingleton<EarlierChecker>();
        s.AddSingleton<FindingVerifier>();
        s.AddSingleton<IncrementalPlanner>();
        s.AddSingleton<BotIdentity>();
        s.AddSingleton<ThreadSync>();
        s.AddSingleton<ScanPublisher>();
        s.AddSingleton<Notifier>();
        s.AddSingleton<NotifyStore>();
        s.AddSingleton<NotificationSender>();
        s.AddHostedService<NotificationHost>();
        s.AddSingleton<ScanProcessor>();
        s.AddSingleton<ScanQueue>();
        s.AddSingleton<GateRefresher>();
        s.AddSingleton<PrIntake>();
        s.AddSingleton<PrPoller>();
        s.AddSingleton<AskQueue>();
        s.AddSingleton<AskService>();
        s.AddSingleton<RetentionCleanup>();
        s.AddSingleton<HealthService>();
        s.AddSingleton<WorkerLock>();
        s.AddSingleton<WorkerStatus>();

        s.AddHostedService<StartupWarnings>();
        s.AddHostedService<ScanWorker>();
        s.AddHostedService<PollerService>();
        s.AddHostedService<AskWorker>();
        s.AddHostedService<RetentionService>();
        s.AddDependencyScanning();
        return s;
    }
}

/// <summary>Loads the rule files at startup, so a broken rule stops the application instead of silently finding nothing.</summary>
public sealed class RuleCatalogCheck(RuleCatalog catalog, ILogger<RuleCatalogCheck> log) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        ScannerWarmup.Run();
        log.LogInformation("{Count} built-in rules loaded", catalog.Rules.Count);
        return Task.CompletedTask;
    }
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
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
