using PrScan.Options;

namespace PrScan.Setup;

/// <summary>Result of a "Test connection" button. <see cref="Models"/> are model names for a provider and repository names for Azure DevOps.</summary>
public sealed record ProbeResult(bool Ok, string Message, IReadOnlyList<string> Models);

/// <summary>The wizard's "Test connection" checks; implemented by <see cref="Probes.SetupProbes"/>.</summary>
public interface ISetupProbes
{
    /// <summary>For Foundry, <c>o.Model</c> holds the comma-separated model or deployment names the admin entered.</summary>
    Task<ProbeResult> TestProviderAsync(ProviderOptions o, CancellationToken ct);

    /// <summary>Reads the bot's identity and lists repositories (<see cref="ProbeResult.Models"/> = repository names).</summary>
    Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct);
}
