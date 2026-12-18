using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using PrScan.Data;
using PrScan.Options;

namespace PrScan.Setup;

/// <summary>
/// The one-time setup code in DataDirectory/setup-code.txt. It proves that the person at /setup can read the server's disk.
/// A missing or empty file means nobody can pass the check (never "empty equals empty").
/// </summary>
public sealed class SetupCode(IOptions<PrScanOptions> options, ILogger<SetupCode> log)
{
    public const string FileName = "setup-code.txt";
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public string FilePath => Path.Combine(options.Value.DataDirectory, FileName);

    public static string Generate() =>
        string.Join('-', Enumerable.Range(0, 4).Select(_ => new string(RandomNumberGenerator.GetItems<char>(Alphabet, 5))));

    public static string Normalize(string? s) =>
        new((s ?? "").Where(c => !char.IsWhiteSpace(c) && c != '-').Select(char.ToUpperInvariant).ToArray());

    /// <summary>Writes a new code unless the file exists.</summary>
    public void EnsureExists()
    {
        if (File.Exists(FilePath)) return;
        Directory.CreateDirectory(options.Value.DataDirectory);
        File.WriteAllText(FilePath, Generate() + Environment.NewLine);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(FilePath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        log.LogWarning("Setup code written to {Path}. Open /setup and enter it to configure PrScan.", FilePath);
    }

    public bool Matches(string? attempt)
    {
        var expected = Normalize(File.Exists(FilePath) ? File.ReadAllText(FilePath) : "");
        var given = Normalize(attempt);
        if (expected.Length == 0 || given.Length == 0) return false;
        return CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(expected), Encoding.UTF8.GetBytes(given));
    }

    public void Delete()
    {
        try { if (File.Exists(FilePath)) File.Delete(FilePath); }
        catch (IOException e) { log.LogWarning("could not delete the setup code file: {Type}", e.GetType().Name); }
    }
}

/// <summary>At most 10 code attempts per remote address and 10 minutes (the built-in fixed window limiter).</summary>
public sealed class SetupAttempts : IDisposable
{
    private readonly PartitionedRateLimiter<string> _limiter = PartitionedRateLimiter.Create<string, string>(ip =>
        RateLimitPartition.GetFixedWindowLimiter(ip, _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = 10, Window = TimeSpan.FromMinutes(10), QueueLimit = 0,
        }));

    public bool TryTake(string ip)
    {
        using var lease = _limiter.AttemptAcquire(ip);
        return lease.IsAcquired;
    }

    public void Dispose() => _limiter.Dispose();
}

/// <summary>
/// The short-lived claim cookie that proves the setup code was entered: signed and time-limited with Data Protection,
/// Secure, HttpOnly, SameSite Strict.
/// </summary>
public sealed class SetupProof(IDataProtectionProvider dp)
{
    public const string CookieName = "__Host-prscan-setup";
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);
    private readonly ITimeLimitedDataProtector _protector = dp.CreateProtector("PrScan.SetupProof.v1").ToTimeLimitedDataProtector();

    public void Grant(HttpResponse response) =>
        response.Cookies.Append(CookieName, _protector.Protect("setup-code-entered", Lifetime), new CookieOptions
        {
            Secure = true, HttpOnly = true, SameSite = SameSiteMode.Strict, Path = "/", MaxAge = Lifetime, IsEssential = true,
        });

    public bool IsValid(HttpRequest request)
    {
        if (!request.Cookies.TryGetValue(CookieName, out var v) || string.IsNullOrEmpty(v)) return false;
        try { return _protector.Unprotect(v) == "setup-code-entered"; }
        catch (CryptographicException) { return false; }
    }
}

/// <summary>After migrations: writes the setup code when setup mode is on, or when sign-in is configured but nobody is Admin yet.</summary>
public sealed class SetupCodeService(SetupState state, SetupCode code, UserStore users) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (state.DevSignInOn) return;
        if (state.SetupMode || !await users.HasEnabledAdminAsync(cancellationToken)) code.EnsureExists();
    }
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
