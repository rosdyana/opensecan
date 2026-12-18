using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration.Memory;

namespace PrScan.Setup;

/// <summary>
/// DataDirectory/settings.protected: a flat JSON object of configuration keys ("PrScan:Entra:TenantId") encrypted with Data Protection.
/// Program.cs reads it before the host exists, so it builds its own provider on the same key folder and application name as the
/// app's Data Protection (see WebExtensions): both read and write the same key ring.
/// </summary>
public static class SettingsFile
{
    public const string FileName = "settings.protected";
    public const string Purpose = "PrScan.Settings.v1";

    public static string PathIn(string dataDirectory) => Path.Combine(dataDirectory, FileName);

    /// <summary>Same folder, application name and key encryption as the app's own Data Protection setup.</summary>
    public static IDataProtectionProvider CreateProvider(string dataDirectory) =>
        DataProtectionProvider.Create(new DirectoryInfo(Path.Combine(dataDirectory, "keys")), b =>
        {
            b.SetApplicationName("PrScan");
            if (OperatingSystem.IsWindows()) b.ProtectKeysWithDpapi(protectToLocalMachine: true);
        });

    /// <summary>
    /// The stored keys, or an empty dictionary when the file does not exist. A file that cannot be decrypted or parsed throws:
    /// falling back to setup mode would let someone replace the sign-in settings.
    /// </summary>
    public static Dictionary<string, string> Read(string dataDirectory, IDataProtector protector)
    {
        var path = PathIn(dataDirectory);
        if (!File.Exists(path)) return new(StringComparer.OrdinalIgnoreCase);
        try
        {
            var json = protector.Unprotect(File.ReadAllText(path));
            var d = JsonSerializer.Deserialize<Dictionary<string, string>>(json) ?? [];
            return new Dictionary<string, string>(d, StringComparer.OrdinalIgnoreCase);
        }
        catch (Exception e) when (e is System.Security.Cryptography.CryptographicException or JsonException or FormatException)
        {
            throw new InvalidOperationException($"{FileName} in the data directory cannot be read ({e.GetType().Name}). " +
                "The Data Protection keys changed or the file is damaged; restore the keys folder or delete the file and run setup again.");
        }
    }

    /// <summary>Atomic: a temp file in the same folder, then a move over the old file.</summary>
    public static void Write(string dataDirectory, IReadOnlyDictionary<string, string> values, IDataProtector protector)
    {
        Directory.CreateDirectory(dataDirectory);
        var path = PathIn(dataDirectory);
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, protector.Protect(JsonSerializer.Serialize(values)));
            File.Move(temp, path, overwrite: true);
        }
        finally { if (File.Exists(temp)) File.Delete(temp); }
    }

    /// <summary>Adds the stored values as the last source, so they win over appsettings and the environment.</summary>
    public static IConfigurationBuilder AddProtectedSettings(this IConfigurationBuilder b, string dataDirectory)
    {
        if (string.IsNullOrWhiteSpace(dataDirectory) || !File.Exists(PathIn(dataDirectory))) return b;
        var values = Read(dataDirectory, CreateProvider(dataDirectory).CreateProtector(Purpose));
        return b.Add(new StoredSettingsSource(values));
    }
}

/// <summary>Marks the provider that holds the stored values, so validation can rebuild the configuration without it.</summary>
public sealed class StoredSettingsSource(Dictionary<string, string> values) : IConfigurationSource
{
    public IConfigurationProvider Build(IConfigurationBuilder builder) =>
        new StoredSettingsProvider(new MemoryConfigurationSource { InitialData = values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value)) });
}

public sealed class StoredSettingsProvider(MemoryConfigurationSource source) : MemoryConfigurationProvider(source);
