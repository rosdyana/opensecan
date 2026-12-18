using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;

namespace PrScan.Setup.Probes;

internal static class ProbeCommon
{
    public const int MaxResponseBytes = 8 * 1024 * 1024;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);
    public const int MaxListed = 500;

    public static ProbeResult Fail(string message) => new(false, message, []);

    public static SocketsHttpHandler NewHandler() => new() { AllowAutoRedirect = false, UseCookies = false };

    /// <summary>Short, safe cause for a failed call. Never includes the exception text, which can echo URLs or headers.</summary>
    public static string DescribeFailure(Exception ex, bool callerCancelled)
    {
        if (callerCancelled) return "the test was cancelled";
        for (var e = ex; e is not null; e = e.InnerException)
        {
            switch (e)
            {
                case AuthenticationException:
                    return "the server certificate is not trusted by this machine (or the TLS handshake failed)";
                case SocketException { SocketErrorCode: SocketError.HostNotFound or SocketError.NoData or SocketError.TryAgain }:
                    return "host not found (check the name or address)";
                case SocketException { SocketErrorCode: SocketError.ConnectionRefused }:
                    return "connection refused (nothing is listening at that address and port)";
                case SocketException { SocketErrorCode: SocketError.TimedOut }:
                case TimeoutException:
                case OperationCanceledException:
                    return "the request timed out";
            }
        }
        return $"could not reach the server ({ex.GetType().Name})";
    }

    public static async Task<string> ReadLimitedAsync(HttpContent content, CancellationToken ct)
    {
        if (content.Headers.ContentLength > MaxResponseBytes) throw new ResponseTooLargeException();
        await using var stream = await content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buf = new byte[16 * 1024];
        int n;
        while ((n = await stream.ReadAsync(buf, ct)) > 0)
        {
            if (ms.Length + n > MaxResponseBytes) throw new ResponseTooLargeException();
            ms.Write(buf, 0, n);
        }
        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public static bool IsAuth(HttpStatusCode c) => c is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden;
}

internal sealed class ResponseTooLargeException : Exception;
