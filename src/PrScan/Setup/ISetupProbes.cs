using PrScan.Options;

namespace PrScan.Setup;

/// <summary>Result of a "Test connection" button. <see cref="Models"/> are model names for a provider and repository names for Azure DevOps.</summary>
public sealed record ProbeResult(bool Ok, string Message, IReadOnlyList<string> Models);

/// <summary>
/// TODO(probes): the real implementation is built separately (src/PrScan/Setup/Probes). Register it in place of
/// <see cref="NotAvailableSetupProbes"/>; the wizard pages already call these two methods and show the result.
/// </summary>
public interface ISetupProbes
{
    /// <summary>For Foundry, <c>o.Model</c> holds the comma-separated model or deployment names the admin entered.</summary>
    Task<ProbeResult> TestProviderAsync(ProviderOptions o, CancellationToken ct);

    /// <summary>Reads the bot's identity and lists repositories (<see cref="ProbeResult.Models"/> = repository names).</summary>
    Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct);
}

/// <summary>Default until the real probes are registered.</summary>
public sealed class NotAvailableSetupProbes : ISetupProbes
{
    private static readonly ProbeResult NotYet = new(false, "Test connection is not available yet.", []);
    public Task<ProbeResult> TestProviderAsync(ProviderOptions o, CancellationToken ct) => Task.FromResult(NotYet);
    public Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct) => Task.FromResult(NotYet);
}
