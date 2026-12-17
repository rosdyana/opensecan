using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Ai;

public interface IProviderRegistry
{
    /// <summary>
    /// The repo's own provider if it has one, otherwise the default. A repo that names a provider which is not
    /// configured gets an error: there is never a fallback, so code cannot leave the chosen provider.
    /// </summary>
    ILlmProvider Resolve(string? repoProvider);
    IReadOnlyList<ILlmProvider> All();
}

public sealed class ProviderRegistry(IOptions<PrScanOptions> options) : IProviderRegistry, IDisposable
{
    private readonly Dictionary<string, ILlmProvider> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _lock = new();

    public void Dispose()
    {
        lock (_lock) foreach (var p in _cache.Values) (p as IDisposable)?.Dispose();
    }

    public ILlmProvider Resolve(string? repoProvider)
    {
        var name = string.IsNullOrWhiteSpace(repoProvider) ? options.Value.DefaultProvider : repoProvider;
        return Get(name);
    }

    public IReadOnlyList<ILlmProvider> All() => options.Value.Providers.Keys.Select(Get).ToList();

    private ILlmProvider Get(string name)
    {
        lock (_lock)
        {
            if (_cache.TryGetValue(name, out var p)) return p;
            if (!options.Value.Providers.TryGetValue(name, out var o)) throw new LlmException($"provider '{name}' is not configured");
            ILlmProvider inner = o.Type switch
            {
                "Foundry" => new FoundryProvider(name, o),
                "OpenAI" => new OpenAiProvider(name, o),
                _ => throw new LlmException($"provider '{name}' has an unknown type"),
            };
            // Outermost: whatever a caller does with the provider, secrets are redacted before they leave.
            p = new RedactingProvider(new ThrottledProvider(inner, o.EffectiveMaxParallelRequests));
            _cache[name] = p;
            return p;
        }
    }
}
