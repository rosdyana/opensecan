using System.Net;
using PrScan.Options;

namespace PrScan.Dependencies;

/// <summary>A downloaded or local archive. When <see cref="Temporary"/> is set the importer deletes it afterwards.</summary>
public sealed record OsvArchive(string Path, bool Temporary, string Source);

public interface IOsvArchiveSource
{
    Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct);
}

/// <summary>
/// Downloads {BaseUrl}/{Ecosystem}/all.zip. https only; the host comes from configuration; a redirect is followed only to the
/// same scheme, host and port; the body is streamed to a temp file under a byte cap.
/// </summary>
public sealed class OsvHttpSource : IOsvArchiveSource, IDisposable
{
    private const int MaxHops = 3;
    private static readonly TimeSpan Overall = TimeSpan.FromMinutes(45);

    private readonly OsvOptions _options;
    private readonly bool _allowLoopbackHttp;
    private readonly HttpClient _client;

    public OsvHttpSource(OsvOptions options) : this(options, allowLoopbackHttp: false) { }

    /// <summary>Test seam: lets a fake server on loopback use plain http. Production code never sets it.</summary>
    internal OsvHttpSource(OsvOptions options, bool allowLoopbackHttp)
    {
        _options = options;
        _allowLoopbackHttp = allowLoopbackHttp;
        _client = new HttpClient(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            ConnectTimeout = TimeSpan.FromSeconds(30),
        }, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    public async Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct)
    {
        var eco = Ecosystems.Canonical(ecosystem) ?? throw new OsvException("unknown ecosystem");
        if (!Uri.TryCreate(_options.BaseUrl.TrimEnd('/') + "/", UriKind.Absolute, out var baseUri) || baseUri.UserInfo.Length > 0 || !SchemeOk(baseUri))
            throw new OsvException("the OSV base URL must be an absolute https URL");
        var url = new Uri(baseUri, eco + "/all.zip");

        Directory.CreateDirectory(tempDirectory);
        var path = Path.Combine(tempDirectory, eco + ".zip");
        if (File.Exists(path)) File.Delete(path);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(Overall);
        try
        {
            for (var hop = 0; ; hop++)
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                using var resp = await _client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                if ((int)resp.StatusCode is 301 or 302 or 303 or 307 or 308)
                {
                    if (hop >= MaxHops || resp.Headers.Location is null) throw new OsvException("too many redirects");
                    var next = new Uri(url, resp.Headers.Location);
                    if (!string.Equals(next.Scheme, url.Scheme, StringComparison.Ordinal) || !string.Equals(next.Host, url.Host, StringComparison.OrdinalIgnoreCase) || next.Port != url.Port)
                        throw new OsvException("the server redirected to another host; refused");
                    url = next;
                    continue;
                }
                if (!resp.IsSuccessStatusCode) throw new OsvException($"the server answered HTTP {(int)resp.StatusCode}");

                var max = _options.MaxDownloadMegabytes * 1024L * 1024;
                if (resp.Content.Headers.ContentLength > max) throw new OsvException("the download is larger than the allowed size");
                await using var body = await resp.Content.ReadAsStreamAsync(cts.Token);
                await using var file = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 64 * 1024, useAsync: true);
                var buf = new byte[128 * 1024];
                long total = 0;
                int n;
                while ((n = await body.ReadAsync(buf, cts.Token)) > 0)
                {
                    total += n;
                    if (total > max) throw new OsvException("the download is larger than the allowed size");
                    await file.WriteAsync(buf.AsMemory(0, n), cts.Token);
                }
                if (total == 0) throw new OsvException("the download is empty");
                return new OsvArchive(path, true, "download");
            }
        }
        catch (HttpRequestException) { TryDelete(path); throw new OsvException("the download failed (network error)"); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { TryDelete(path); throw new OsvException("the download timed out"); }
        catch { TryDelete(path); throw; }
    }

    private bool SchemeOk(Uri u) =>
        u.Scheme == Uri.UriSchemeHttps ||
        (_allowLoopbackHttp && u.Scheme == Uri.UriSchemeHttp && (u.IsLoopback || u.Host == "localhost"));

    private static void TryDelete(string p)
    {
        try { File.Delete(p); } catch (IOException) { /* best effort */ }
    }

    public void Dispose() => _client.Dispose();
}

/// <summary>Imports from a folder the operator filled by hand (for servers without internet): {Ecosystem}/all.zip or {Ecosystem}.zip.</summary>
public sealed class OsvFolderSource(string folder) : IOsvArchiveSource
{
    public Task<OsvArchive> FetchAsync(string ecosystem, string tempDirectory, CancellationToken ct)
    {
        var eco = Ecosystems.Canonical(ecosystem) ?? throw new OsvException("unknown ecosystem");
        string[] candidates = [Path.Combine(folder, eco, "all.zip"), Path.Combine(folder, eco + ".zip"), Path.Combine(folder, eco + "-all.zip")];
        foreach (var c in candidates)
            if (File.Exists(c)) return Task.FromResult(new OsvArchive(c, false, "folder"));
        // Case-insensitive fallback on case-sensitive file systems.
        if (Directory.Exists(folder))
            foreach (var f in Directory.EnumerateFiles(folder, "*.zip", SearchOption.TopDirectoryOnly))
                if (string.Equals(Path.GetFileNameWithoutExtension(f), eco, StringComparison.OrdinalIgnoreCase)) return Task.FromResult(new OsvArchive(f, false, "folder"));
        throw new OsvException($"no archive for {eco} in the import folder");
    }
}
