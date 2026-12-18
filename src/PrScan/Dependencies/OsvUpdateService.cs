using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Dependencies;

/// <summary>Refreshes the OSV copy about once a day, with jitter. It never overlaps itself (the database serializes updates) and no error stops the service.</summary>
public sealed class OsvUpdateService(OsvDatabase db, IOptions<PrScanOptions> options, TimeProvider time, ILogger<OsvUpdateService> log, PrScan.Setup.SetupState? setup = null) : BackgroundService
{
    private static readonly TimeSpan RetryAfterFailure = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var o = options.Value.Osv;
        if (!o.Enabled || setup?.SetupMode == true) return;
        try
        {
            await Task.Delay(Jitter(TimeSpan.FromMinutes(Math.Min(o.JitterMinutes, 5))), time, stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                var wait = TimeSpan.FromHours(o.RefreshHours);
                try
                {
                    var results = await db.UpdateAsync(TimeSpan.FromHours(o.RefreshHours), stoppingToken);
                    if (results.Any(r => r.Outcome == OsvUpdateOutcome.Failed)) wait = RetryAfterFailure;
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { throw; }
                catch (Exception e)
                {
                    log.LogError(e, "OSV refresh failed unexpectedly");
                    wait = RetryAfterFailure;
                }
                await Task.Delay(wait + Jitter(TimeSpan.FromMinutes(o.JitterMinutes)), time, stoppingToken);
            }
        }
        catch (OperationCanceledException) { /* shutting down */ }
    }

    private static TimeSpan Jitter(TimeSpan max) => max <= TimeSpan.Zero ? TimeSpan.Zero : TimeSpan.FromSeconds(Random.Shared.NextDouble() * max.TotalSeconds);
}
