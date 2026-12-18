namespace PrScan.Setup.Probes;

/// <summary>The two Test connection actions of the setup wizard.</summary>
public sealed class SetupProbes : ISetupProbes
{
    private readonly ProviderProbe _provider = new();
    private readonly AdoProbe _ado = new();

    public Task<ProbeResult> TestProviderAsync(PrScan.Options.ProviderOptions o, CancellationToken ct) => _provider.TestAsync(o, ct);
    public Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct) => _ado.TestAsync(collectionUrl, pat, ct);
}
