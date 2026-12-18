using System.Net;
using System.Text.RegularExpressions;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Scanners;

namespace PrScan.Tests;

public class TokenTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync() => _f = await PagesFixture.CreateAsync();
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    private static readonly Regex TokenRx = new("prscan_[A-Za-z0-9_-]{43}");

    private async Task<HttpStatusCode> McpStatusAsync(string? bearer)
    {
        using var c = McpKit.Http(_f, bearer);
        return (await c.SendAsync(McpKit.Initialize())).StatusCode;
    }

    [Fact]
    public async Task Create_shows_the_token_once_and_stores_only_its_hash()
    {
        var s = _f.As(Roles.Viewer);
        var r = await s.PostWithTokenAsync("/tokens?handler=Create", [new("name", "my laptop"), new("days", "10")], "/tokens");
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Contains("no-store", r.Headers.CacheControl?.ToString());
        var token = TokenRx.Match(await r.Content.ReadAsStringAsync()).Value;
        Assert.NotEmpty(token);

        var again = await s.GetBodyAsync("/tokens");
        Assert.DoesNotMatch(TokenRx, again.Body);
        Assert.Contains("my laptop", again.Body);

        var row = Assert.Single(await _f.Get<AccessTokenStore>().ListByOwnerAsync("tester@example.test"));
        Assert.NotEqual(token, row.Hash);
        Assert.Equal(TokenSecrets.Hash(token), row.Hash);
        Assert.Equal(64, row.Hash.Length);
        Assert.Equal("Viewer", row.Roles);
        Assert.InRange((row.Expires - row.Created).TotalDays, 9.99, 10.01);
        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(token));

        var audit = await _f.Get<AuditStore>().ListAsync(100);
        Assert.Contains(audit, a => a.Action == "token-create" && a.Detail.Contains("my laptop"));
        Assert.DoesNotContain(audit, a => a.Detail.Contains(token, StringComparison.Ordinal) || a.Actor.Contains(token, StringComparison.Ordinal));
    }

    [Fact]
    public void Token_format_is_prefix_plus_43_base64url_characters()
    {
        var a = TokenSecrets.NewToken();
        Assert.Matches("^prscan_[A-Za-z0-9_-]{43}$", a);
        Assert.NotEqual(a, TokenSecrets.NewToken());
    }

    [Theory]
    [InlineData("0")]
    [InlineData("91")]
    [InlineData("-5")]
    public async Task Expiry_outside_1_to_90_days_is_refused(string days)
    {
        var s = _f.As(Roles.Viewer);
        var r = await s.PostWithTokenAsync("/tokens?handler=Create", [new("name", "x"), new("days", days)], "/tokens");
        Assert.DoesNotMatch(TokenRx, await r.Content.ReadAsStringAsync());
        Assert.Empty(await _f.Get<AccessTokenStore>().ListByOwnerAsync("tester@example.test"));
    }

    [Fact]
    public async Task Revoke_works_and_a_revoked_or_expired_token_gets_401()
    {
        var token = await McpKit.MakeTokenAsync(_f, "tester@example.test", [Roles.Viewer]);
        var expired = await McpKit.MakeTokenAsync(_f, "tester@example.test", [Roles.Viewer], TimeSpan.FromSeconds(-5));
        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(token));
        Assert.Equal(HttpStatusCode.Unauthorized, await McpStatusAsync(expired));

        var store = _f.Get<AccessTokenStore>();
        var id = (await store.FindByHashAsync(TokenSecrets.Hash(token)))!.Id;
        var r = await _f.As(Roles.Viewer).PostWithTokenAsync($"/tokens?handler=Revoke&id={id}", [], "/tokens");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.True((await store.GetAsync(id))!.Revoked);
        Assert.Equal(HttpStatusCode.Unauthorized, await McpStatusAsync(token));
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(100), a => a.Action == "token-revoke");
    }

    [Fact]
    public async Task Unknown_malformed_and_wrong_prefix_tokens_get_401_with_a_bare_bearer_challenge()
    {
        foreach (var bearer in new[] { null, "", "prscan_" + new string('A', 43), "notours", "prscan_" + new string('A', 500) })
        {
            using var c = McpKit.Http(_f, bearer);
            var r = await c.SendAsync(McpKit.Initialize());
            Assert.Equal(HttpStatusCode.Unauthorized, r.StatusCode);
            var www = string.Join(",", r.Headers.WwwAuthenticate.Select(h => h.ToString()));
            Assert.Equal("Bearer", www);
            Assert.DoesNotContain("resource_metadata", www);
        }
    }

    [Fact]
    public async Task A_viewer_cannot_revoke_another_persons_token_but_an_admin_can_and_sees_all()
    {
        var token = await McpKit.MakeTokenAsync(_f, "bob", [Roles.Viewer], name: "bobs token");
        var store = _f.Get<AccessTokenStore>();
        var id = (await store.FindByHashAsync(TokenSecrets.Hash(token)))!.Id;

        var other = await _f.AsNamed("mallory", Roles.Viewer).PostWithTokenAsync($"/tokens?handler=Revoke&id={id}", [], "/tokens");
        Assert.Equal(HttpStatusCode.Redirect, other.StatusCode);
        Assert.False((await store.GetAsync(id))!.Revoked);
        Assert.DoesNotContain("bobs token", (await _f.AsNamed("mallory", Roles.Viewer).GetBodyAsync("/tokens")).Body);

        Assert.Equal(HttpStatusCode.Forbidden, (await _f.As(Roles.Reviewer).GetAsync("/admin/tokens")).StatusCode);
        var admin = _f.As(Roles.Admin);
        Assert.Contains("bobs token", (await admin.GetBodyAsync("/admin/tokens")).Body);
        var r = await admin.PostWithTokenAsync($"/admin/tokens?handler=Revoke&id={id}", [], "/admin/tokens");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.True((await store.GetAsync(id))!.Revoked);
    }

    [Fact]
    public async Task Tokens_pages_need_the_view_role_and_a_post_needs_antiforgery()
    {
        Assert.Equal(HttpStatusCode.Redirect, (await _f.Anonymous().GetAsync("/tokens")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _f.As("Superuser").GetAsync("/tokens")).StatusCode);
        var noToken = await _f.As(Roles.Viewer).PostAsync("/tokens?handler=Create", [new("name", "x"), new("days", "5")]);
        Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);
    }

    [Fact]
    public async Task The_roles_column_is_only_a_snapshot_the_owners_current_role_decides_and_last_used_moves_at_most_once_a_minute()
    {
        var token = await McpKit.MakeTokenAsync(_f, "carol", [Roles.Reviewer, "Bogus"]);
        var store = _f.Get<AccessTokenStore>();
        var id = (await store.FindByHashAsync(TokenSecrets.Hash(token)))!.Id;
        Assert.Equal("Reviewer,Bogus", (await store.GetAsync(id))!.Roles); // kept for the record, not trusted
        var dave = await McpKit.MakeTokenAsync(_f, "dave", [Roles.Reviewer]);
        Assert.Equal(HttpStatusCode.OK, await McpStatusAsync(dave));
        await _f.Get<UserStore>().SeedAsync("dave", "dave", ""); // the owner's role is gone: the snapshot does not help
        Assert.Equal(HttpStatusCode.Forbidden, await McpStatusAsync(dave));
        Assert.Null((await store.GetAsync(id))!.LastUsed);
        await McpStatusAsync(token);
        var first = (await store.GetAsync(id))!.LastUsed;
        Assert.NotNull(first);
        await McpStatusAsync(token);
        Assert.Equal(first, (await store.GetAsync(id))!.LastUsed);
    }

    [Fact]
    public void The_secrets_scanner_knows_the_prscan_token_format()
    {
        var token = TokenSecrets.NewToken();
        var hit = Assert.Single(SecretDetectors.Find($"Authorization: Bearer {token}"));
        Assert.Equal("prscan-token", hit.RuleId);
        Assert.Equal(token, hit.Value);
        Assert.Single(SecretDetectors.Find($"const t = \"{token}\";"), h => h.RuleId == "prscan-token");
        Assert.DoesNotContain(SecretDetectors.Find("prscan_short"), h => h.RuleId == "prscan-token");
    }
}
