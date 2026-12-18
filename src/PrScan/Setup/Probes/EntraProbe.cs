using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace PrScan.Setup.Probes;

/// <summary>
/// Test for the Microsoft Entra values: does the tenant exist, and does Microsoft accept the client ID and secret
/// (a client-credentials token request, which needs no user). Messages are fixed text: the secret and the response body are never echoed.
/// </summary>
public sealed partial class EntraProbe(string authority = EntraProbe.DefaultAuthority, Func<HttpMessageHandler>? innerHandler = null)
{
    public const string DefaultAuthority = "https://login.microsoftonline.com";

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")] private static partial Regex TenantRx();

    public async Task<ProbeResult> TestAsync(string tenantId, string clientId, string clientSecret, CancellationToken ct)
    {
        tenantId = (tenantId ?? "").Trim();
        clientId = (clientId ?? "").Trim();
        clientSecret = (clientSecret ?? "").Trim();
        if (!TenantRx().IsMatch(tenantId)) return ProbeCommon.Fail("The tenant ID is not valid. It is the directory ID, a GUID.");
        if (clientId.Length == 0) return ProbeCommon.Fail("The client ID is required.");
        if (clientSecret.Length == 0) return ProbeCommon.Fail("The client secret is required to test it.");

        var host = new Uri(authority).Host;
        var root = authority.TrimEnd('/') + "/" + Uri.EscapeDataString(tenantId);
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(ProbeCommon.Timeout);
            using var http = new HttpClient(innerHandler?.Invoke() ?? ProbeCommon.NewHandler()) { Timeout = ProbeCommon.Timeout, MaxResponseContentBufferSize = ProbeCommon.MaxResponseBytes };

            using (var disc = await http.GetAsync(root + "/v2.0/.well-known/openid-configuration", HttpCompletionOption.ResponseHeadersRead, cts.Token))
            {
                var c = disc.StatusCode;
                if (c is HttpStatusCode.BadRequest or HttpStatusCode.NotFound) return ProbeCommon.Fail("This tenant ID was not found.");
                if (!disc.IsSuccessStatusCode) return Odd(c, host);
            }

            using var body = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials", ["client_id"] = clientId, ["client_secret"] = clientSecret,
                ["scope"] = "https://graph.microsoft.com/.default",
            });
            using var resp = await http.PostAsync(root + "/oauth2/v2.0/token", body, cts.Token);
            if (resp.StatusCode == HttpStatusCode.OK) return new ProbeResult(true, "Microsoft accepted the tenant, client ID and secret.", []);
            if (resp.StatusCode is not (HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized)) return Odd(resp.StatusCode, host);

            var (codes, error) = Parse(await ProbeCommon.ReadLimitedAsync(resp.Content, cts.Token));
            if (codes.Contains(700016)) return ProbeCommon.Fail("No app with this Client ID in this tenant.");
            if (codes.Contains(7000215)) return ProbeCommon.Fail("The client secret is wrong.");
            if (codes.Contains(7000222)) return ProbeCommon.Fail("The client secret has expired.");
            if (codes.Contains(90002) || codes.Contains(900023)) return ProbeCommon.Fail("This tenant ID was not found.");
            if (error == "invalid_client") return ProbeCommon.Fail("Client ID or secret was refused.");
            return ProbeCommon.Fail("Microsoft refused the request" + (codes.Count > 0 ? $" (AADSTS{codes[0]})." : "."));
        }
        catch (ResponseTooLargeException) { return ProbeCommon.Fail("The test failed: the server's answer was too large."); }
        catch (Exception ex)
        {
            return new ProbeResult(false, "The test failed: " + ProbeCommon.DescribeFailure(ex, ct.IsCancellationRequested)
                + $". This server must be able to reach {host}.", [], Unreachable: !ct.IsCancellationRequested);
        }
    }

    private static ProbeResult Odd(HttpStatusCode c, string host) =>
        new(false, $"{host} answered {(int)c}. This server must be able to reach it directly.", [], Unreachable: true);

    private static (List<int> Codes, string? Error) Parse(string text)
    {
        List<int> codes = [];
        string? error = null;
        try
        {
            using var doc = JsonDocument.Parse(text);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return (codes, null);
            if (r.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String) error = e.GetString();
            if (r.TryGetProperty("error_codes", out var a) && a.ValueKind == JsonValueKind.Array)
                foreach (var x in a.EnumerateArray()) if (x.ValueKind == JsonValueKind.Number && x.TryGetInt32(out var n)) codes.Add(n);
        }
        catch (JsonException) { }
        return (codes, error);
    }
}
