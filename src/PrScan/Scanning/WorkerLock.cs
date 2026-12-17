using Microsoft.Extensions.Options;
using PrScan.Options;

namespace PrScan.Scanning;

/// <summary>Exclusive lock file so only one process works the queue when IIS overlaps old and new worker processes.</summary>
public sealed class WorkerLock(IOptions<PrScanOptions> options) : IDisposable
{
    private FileStream? _file;
    public bool Held => _file is not null;

    public bool TryAcquire()
    {
        if (_file is not null) return true;
        try
        {
            Directory.CreateDirectory(options.Value.DataDirectory);
            _file = new FileStream(Path.Combine(options.Value.DataDirectory, "worker.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return false; }
    }

    public async Task AcquireAsync(TimeSpan retry, CancellationToken ct)
    {
        while (!TryAcquire()) await Task.Delay(retry, ct);
    }

    public void Dispose() { _file?.Dispose(); _file = null; }
}
