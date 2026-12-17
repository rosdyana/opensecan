using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Scanners;

/// <summary>
/// The random key for the HMAC that identifies a secret: the finding's identity never contains the secret itself, but the same
/// secret always gives the same identity. Created once in DataDirectory, readable by the owner only where the OS supports it.
/// </summary>
public sealed class ScannerKey(IOptions<PrScanOptions> options)
{
    private const int Size = 32;
    private byte[]? _key;
    private readonly Lock _lock = new();

    public string Hmac(string value) => Convert.ToHexStringLower(HMACSHA256.HashData(Key(), Encoding.UTF8.GetBytes(value)));

    private byte[] Key()
    {
        lock (_lock) return _key ??= LoadOrCreate();
    }

    private byte[] LoadOrCreate()
    {
        var dir = options.Value.DataDirectory;
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, "scanner-hmac.key");
        for (var attempt = 0; attempt < 20; attempt++)
        {
            if (File.Exists(path))
            {
                var existing = File.ReadAllBytes(path);
                if (existing.Length == Size) return existing;
                Thread.Sleep(50); // another process may still be writing it
                continue;
            }
            var fresh = RandomNumberGenerator.GetBytes(Size);
            try
            {
                var fo = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                // Created with the final permissions from the start: there is no moment where others could read it.
                if (!OperatingSystem.IsWindows()) fo.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using var fs = new FileStream(path, fo);
                fs.Write(fresh);
                return fresh;
            }
            catch (IOException) { /* created by another process in the meantime: read that one */ }
        }
        throw new InvalidOperationException("the scanner key file could not be read or created");
    }
}
