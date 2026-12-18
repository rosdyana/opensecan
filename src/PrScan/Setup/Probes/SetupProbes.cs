namespace PrScan.Setup.Probes;

/// <summary>The two Test connection actions of the setup wizard. Implements ISetupProbes once that interface is merged.</summary>
public sealed class SetupProbes
{
    private readonly ProviderProbe _provider = new();
    private readonly AdoProbe _ado = new();

    public Task<ProbeResult> TestProviderAsync(PrScan.Options.ProviderOptions o, CancellationToken ct) => _provider.TestAsync(o, ct);
    public Task<ProbeResult> TestAdoAsync(string collectionUrl, string pat, CancellationToken ct) => _ado.TestAsync(collectionUrl, pat, ct);
}
