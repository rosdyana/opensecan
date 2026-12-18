using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Setup;

public sealed record SaveResult(bool Saved, IReadOnlyList<string> Errors, IReadOnlyList<string> ChangedKeys)
{
    public bool Ok => Errors.Count == 0;
}

/// <summary>
/// Reads and writes DataDirectory/settings.protected. The file is rewritten as a whole, so callers pass the complete dictionary
/// (a provider that is gone is simply not in it). A save validates the merged configuration, writes atomically, audits the
/// NAMES of changed keys (never values) and asks for a restart so every IOptions reader sees the new values.
/// </summary>
public sealed class SettingsStore(IOptions<PrScanOptions> options, IConfiguration config, IDataProtectionProvider dp, AuditStore audit,
    IAppRestarter restarter, IEnumerable<IValidateOptions<PrScanOptions>> validators)
{
    private string Dir => options.Value.DataDirectory;
    private IDataProtector Protector => dp.CreateProtector(SettingsFile.Purpose);
    private static readonly Lock WriteLock = new();

    public Dictionary<string, string> Read() => SettingsFile.Read(Dir, Protector);

    /// <summary>Messages from the same validators that guard startup, run on what the configuration would be after this save.</summary>
    public IReadOnlyList<string> Validate(IReadOnlyDictionary<string, string> full)
    {
        // Everything except the stored values (appsettings, environment, ...) plus the new full dictionary on top.
        List<IConfigurationProvider> providers = config is IConfigurationRoot root
            ? [.. root.Providers.Where(p => p is not StoredSettingsProvider)]
            : [];
        providers.Add(new MemoryConfigurationProvider(new MemoryConfigurationSource
        {
            InitialData = full.Select(kv => new KeyValuePair<string, string?>(kv.Key, kv.Value)),
        }));
        var merged = new PrScanOptions();
        new ConfigurationRoot(providers).GetSection(PrScanOptions.Section).Bind(merged);
        return [.. validators.Select(v => v.Validate(null, merged)).Where(r => r.Failed).SelectMany(r => r.Failures ?? [])];
    }

    public async Task<SaveResult> SaveAsync(Dictionary<string, string> full, string actor, CancellationToken ct = default)
    {
        var errors = Validate(full);
        if (errors.Count > 0) return new SaveResult(false, errors, []);

        List<string> changed;
        lock (WriteLock)
        {
            var old = Read();
            changed = [.. full.Keys.Union(old.Keys, StringComparer.OrdinalIgnoreCase)
                .Where(k => !(full.TryGetValue(k, out var n) && old.TryGetValue(k, out var o) && n == o))
                .Order(StringComparer.OrdinalIgnoreCase)];
            if (changed.Count == 0) return new SaveResult(false, [], []);
            SettingsFile.Write(Dir, full, Protector);
        }
        await audit.AddAsync(actor, "settings-change", "keys: " + string.Join(", ", changed), ct);
        restarter.Restart();
        return new SaveResult(true, [], changed);
    }
}
