using MailKit.Security;
using MimeKit;
using PrScan.Options;

namespace PrScan.Notifications;

/// <summary>Thrown with a message that is safe to store and show: it holds no secret.</summary>
public sealed class NotifyException(string message) : Exception(message);

public static class SmtpMailer
{
    /// <summary>Sends one plain-text message. The server certificate is checked against the machine's trust store; there is no way around it.</summary>
    public static async Task SendAsync(SmtpOptions o, IReadOnlyList<string> to, string subject, string body, CancellationToken ct)
    {
        if (!o.Configured) throw new NotifyException("SMTP is not set up in Admin, Settings");
        if (o.Security == "None" && !o.AllowInsecureNone && !Addresses.IsLoopbackHost(o.Host)) throw new NotifyException("security None is not allowed for this host");
        var msg = new MimeMessage();
        msg.From.Add(MailboxAddress.Parse(o.From));
        foreach (var t in to) msg.To.Add(MailboxAddress.Parse(t));
        msg.Subject = NotifyMessage.Clean(subject, 200);
        msg.Body = new TextPart("plain") { Text = body };
        var secure = o.Security switch { "SslOnConnect" => SecureSocketOptions.SslOnConnect, "None" => SecureSocketOptions.None, _ => SecureSocketOptions.StartTls };
        try
        {
            using var client = new MailKit.Net.Smtp.SmtpClient { Timeout = 15_000 };
            await client.ConnectAsync(o.Host, o.Port, secure, ct);
            if (o.User.Length > 0) await client.AuthenticateAsync(o.User, o.Password, ct);
            await client.SendAsync(new MailKit.SendRequest(msg), ct);
            await client.DisconnectAsync(true, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e)
        {
            throw new NotifyException(Describe(e, o));
        }
    }

    private static string Describe(Exception e, SmtpOptions o)
    {
        var text = e switch
        {
            AuthenticationException => "the SMTP server refused the user name or password",
            SslHandshakeException => "the SMTP server's TLS certificate is not trusted by this machine",
            MailKit.Net.Smtp.SmtpCommandException c => $"the SMTP server answered {(int)c.StatusCode}",
            MailKit.Net.Smtp.SmtpProtocolException => "the SMTP server did not follow the protocol (check port and security)",
            NotSupportedException => "the SMTP server does not offer the chosen security",
            System.Net.Sockets.SocketException => "cannot connect to the SMTP server",
            TimeoutException => "the SMTP server did not answer in time",
            IOException => "the connection to the SMTP server broke",
            _ => e.GetType().Name,
        };
        return text;
    }
}

public sealed class TeamsWebhook(NotifyOptions o)
{
    // No redirects (the URL carries a signature that must not travel on), no cookies, no proxy credentials.
    private static readonly HttpClient Client = new(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, PooledConnectionLifetime = TimeSpan.FromMinutes(2) })
    { Timeout = Timeout.InfiniteTimeSpan };

    public async Task PostAsync(string url, string json, CancellationToken ct)
    {
        if (!Addresses.IsValidWebhook(url, o)) throw new NotifyException("the Teams webhook URL is not an https URL");
        if (System.Text.Encoding.UTF8.GetByteCount(json) > 27_000) throw new NotifyException("the message is larger than the 28 KB Teams limit");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(o.TimeoutSeconds, 1, 60)));
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, url) { Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json") };
            using var resp = await Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
            await DrainAsync(resp, cts.Token);
            var code = (int)resp.StatusCode;
            if (code is >= 200 and < 300) return;
            throw new NotifyException(code is >= 300 and < 400 ? $"the webhook answered with a redirect (HTTP {code}), which is not followed" : $"the webhook answered HTTP {code}");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new NotifyException("the webhook did not answer in 10 seconds"); }
        catch (HttpRequestException) { throw new NotifyException("cannot reach the webhook host"); }
    }

    /// <summary>Reads at most 8 KB of the answer and throws it away.</summary>
    private static async Task DrainAsync(HttpResponseMessage resp, CancellationToken ct)
    {
        await using var s = await resp.Content.ReadAsStreamAsync(ct);
        var buf = new byte[1024];
        for (var total = 0; total < 8192;)
        {
            var n = await s.ReadAsync(buf, ct);
            if (n == 0) return;
            total += n;
        }
    }
}
