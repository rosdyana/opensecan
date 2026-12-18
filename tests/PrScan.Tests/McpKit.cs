using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using PrScan.Data;

namespace PrScan.Tests;

/// <summary>Helpers for the MCP tests: tokens made straight in the store, and a real MCP client over the in-process test server.</summary>
public static class McpKit
{
    public static async Task<string> MakeTokenAsync(PagesFixture f, string owner, string[] roles, TimeSpan? lifetime = null, string name = "test")
    {
        var token = TokenSecrets.NewToken();
        // A token uses its owner's current role from the users table, so the owner needs a row.
        await f.Get<UserStore>().SeedAsync(owner, owner, PrScan.Auth.Roles.All.Reverse().FirstOrDefault(r => roles.Contains(r)) ?? "");
        await f.Get<AccessTokenStore>().CreateAsync(TokenSecrets.Hash(token), owner, owner, name, roles, lifetime ?? TimeSpan.FromDays(30));
        return token;
    }

    public static HttpClient Http(PagesFixture f, string? bearer = null)
    {
        var c = f.Factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri("https://localhost/") });
        if (bearer is not null) c.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", "Bearer " + bearer);
        return c;
    }

    public static async Task<McpClient> ConnectAsync(PagesFixture f, string token, string path = "/mcp") =>
        await McpClient.CreateAsync(new HttpClientTransport(
            new HttpClientTransportOptions { Endpoint = new Uri("https://localhost" + path), TransportMode = HttpTransportMode.StreamableHttp },
            Http(f, token), null, ownsHttpClient: true));

    public static HttpRequestMessage Initialize(string path = "/mcp")
    {
        var body = """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}""";
        var req = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        req.Headers.TryAddWithoutValidation("Accept", "application/json, text/event-stream");
        return req;
    }

    public static string Text(CallToolResult r) => string.Concat(r.Content.OfType<TextContentBlock>().Select(b => b.Text));

    public static async Task<(CallToolResult Result, JsonElement Json)> CallAsync(McpClient c, string tool, Dictionary<string, object?> args)
    {
        var r = await c.CallToolAsync(tool, args);
        var text = Text(r);
        JsonElement j = default;
        if (r.IsError != true) j = JsonDocument.Parse(text).RootElement.Clone();
        return (r, j);
    }
}
