using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Dependencies;

public static class DependencyServiceCollectionExtensions
{
    /// <summary>
    /// Registers the dependency scanner and the OSV database. The daily refresh job only runs when <c>PrScan:Osv:Enabled</c> is true.
    /// Nothing is downloaded at registration time.
    /// </summary>
    public static IServiceCollection AddDependencyScanning(this IServiceCollection s)
    {
        s.AddSingleton<IOsvArchiveSource>(sp =>
        {
            var o = sp.GetRequiredService<IOptions<PrScanOptions>>().Value.Osv;
            return string.IsNullOrEmpty(o.LocalFolder) ? new OsvHttpSource(o) : new OsvFolderSource(o.LocalFolder);
        });
        s.AddSingleton(sp =>
        {
            var o = sp.GetRequiredService<IOptions<PrScanOptions>>().Value;
            return new OsvDatabase(Path.Combine(o.DataDirectory, "osv"), o.Osv, sp.GetRequiredService<IOsvArchiveSource>(),
                sp.GetRequiredService<TimeProvider>(), sp.GetRequiredService<ILogger<OsvDatabase>>());
        });
        s.AddSingleton<IAdvisorySource>(sp => sp.GetRequiredService<OsvDatabase>());
        s.AddSingleton(new PackageSetBuilder());
        s.AddSingleton(sp => new DependencyAnalyzer(sp.GetRequiredService<IAdvisorySource>(), sp.GetRequiredService<IOptions<PrScanOptions>>().Value.Osv.MaxParallelChecks));
        s.AddSingleton<DependencyScanService>();
        s.AddSingleton<OsvUpdateTrigger>();
        s.AddHostedService<OsvUpdateService>();
        return s;
    }
}
