namespace PrScan.Setup.Probes;

/// <summary>The Test connection actions of the setup wizard.</summary>
public sealed class SetupProbes : ISetupProbes
{
    private readonly ProviderProbe _provider = new();
    private readonly AdoProbe _ado = new();
    private readonly EntraProbe _entra = new();

    public Task<ProbeResult> TestProviderAsync(PrScan.Options.ProviderOptions o, CancellationToken ct) => _provider.TestAsync(o, ct);
    public Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct) => _ado.TestAsync(collectionUrl, pat, ct);
    public Task<ProbeResult> TestEntraAsync(string tenantId, string clientId, string clientSecret, CancellationToken ct) => _entra.TestAsync(tenantId, clientId, clientSecret, ct);
}
