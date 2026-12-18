using PrScan.Options;

namespace PrScan.Setup;

/// <summary>Result of a "Test connection" button.</summary>
/// <param name="Ok">The check passed.</param>
/// <param name="Message">Short, safe text for the admin.</param>
/// <param name="Models">Model names for a provider and repository names for Azure DevOps.</param>
/// <param name="Unreachable">The failure was a network problem (Microsoft could not be reached), not an answer that rejected the values.</param>
public sealed record ProbeResult(bool Ok, string Message, IReadOnlyList<string> Models, bool Unreachable = false);

/// <summary>The wizard's "Test connection" checks; implemented by <see cref="Probes.SetupProbes"/>.</summary>
public interface ISetupProbes
{
    /// <summary>For Foundry, <c>o.Model</c> holds the comma-separated model or deployment names the admin entered.</summary>
    Task<ProbeResult> TestProviderAsync(ProviderOptions o, CancellationToken ct);

    /// <summary>Reads the bot's identity and lists repositories (<see cref="ProbeResult.Models"/> = repository names).</summary>
    Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct);

    /// <summary>Checks the tenant, then the client ID and secret, against Microsoft (client-credentials token request).</summary>
    Task<ProbeResult> TestEntraAsync(string tenantId, string clientId, string clientSecret, CancellationToken ct);
}
