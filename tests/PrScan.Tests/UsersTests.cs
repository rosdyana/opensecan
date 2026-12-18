using System.Net;
using System.Security.Claims;
using Microsoft.AspNetCore.DataProtection;
using PrScan.Auth;
using PrScan.Data;
using PrScan.Setup;

namespace PrScan.Tests;

public class UsersTests : IAsyncLifetime
{
    private PagesFixture _f = null!;
    public async ValueTask InitializeAsync() => _f = await PagesFixture.CreateAsync();
    public ValueTask DisposeAsync() => _f.DisposeAsync();

    private UserStore Users => _f.Get<UserStore>();

    private static ClaimsPrincipal Person(string oid, string name, params string[] entraRoles) =>
        new(new ClaimsIdentity([new Claim("oid", oid), new Claim("preferred_username", name), .. entraRoles.Select(r => new Claim("roles", r))], "test", "name", "roles"));

    private async Task<Session> AdminAsync(string name = "boss@example.test")
    {
        var s = _f.AsNamed(name, Roles.Admin);
        return await Task.FromResult(s);
    }

    [Fact]
    public async Task The_first_person_with_the_setup_proof_becomes_Admin_and_the_setup_code_is_deleted()
    {
        var provisioning = _f.Get<UserProvisioning>();
        var codeFile = _f.Get<SetupCode>().FilePath;
        Assert.True(File.Exists(codeFile)); // sign-in was configured but nobody is Admin: the code is there

        Assert.Equal(Roles.Admin, await provisioning.SignInAsync(Person("p1", "first@example.test"), setupProof: true, default));
        Assert.False(File.Exists(codeFile));
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(), a => a.Action == "first-admin" && a.Actor.Contains("p1", StringComparison.Ordinal));

        // A second person, even with the proof, is a Viewer: an Admin exists now.
        Assert.Equal(Roles.Viewer, await provisioning.SignInAsync(Person("p2", "second@example.test"), setupProof: true, default));
        Assert.Equal(Roles.Viewer, await provisioning.SignInAsync(Person("p3", "third@example.test"), setupProof: false, default));
        // And the first one stays Admin on the next sign-in.
        Assert.Equal(Roles.Admin, await provisioning.SignInAsync(Person("p1", "first@example.test"), setupProof: false, default));
    }

    [Fact]
    public async Task Without_the_setup_proof_nobody_becomes_Admin_and_Entra_roles_are_ignored()
    {
        var provisioning = _f.Get<UserProvisioning>();
        Assert.Equal(Roles.Viewer, await provisioning.SignInAsync(Person("q1", "q1@example.test", "Admin", "Reviewer"), setupProof: false, default));
        Assert.False(await Users.HasEnabledAdminAsync());
        // With the proof the same person is promoted (they already have a row), once.
        Assert.Equal(Roles.Admin, await provisioning.SignInAsync(Person("q1", "q1@example.test"), setupProof: true, default));
        Assert.Equal(Roles.Viewer, await provisioning.SignInAsync(Person("q2", "q2@example.test", "Admin"), setupProof: true, default));
        Assert.Equal("q1@example.test", (await Users.ListAsync()).Single(u => u.Role == Roles.Admin).Name);
    }

    [Fact]
    public async Task A_disabled_person_cannot_become_the_first_Admin()
    {
        await Users.SeedAsync("d1", "d1@example.test", Roles.Viewer, disabled: true);
        Assert.Null(await _f.Get<UserProvisioning>().SignInAsync(Person("d1", "d1@example.test"), setupProof: true, default));
        Assert.False(await Users.HasEnabledAdminAsync());
    }

    [Fact]
    public async Task The_whole_sign_in_makes_the_first_Admin_even_though_the_Strict_cookie_is_not_sent_on_the_return_from_Microsoft()
    {
        var protector = _f.Get<IDataProtectionProvider>().CreateProtector("PrScan.SetupProof.v1").ToTimeLimitedDataProtector();
        var s = _f.Anonymous();
        s.Cookies[SetupProof.CookieName] = protector.Protect("setup-code-entered", TimeSpan.FromMinutes(5));
        var start = await s.GetAsync("/signin");
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var q = System.Web.HttpUtility.ParseQueryString(start.Headers.Location!.Query);
        _f.Oidc.Nonce = q["nonce"]!;
        s.Cookies.Remove(SetupProof.CookieName); // a cross-site redirect does not carry a SameSite=Strict cookie
        var cb = await s.GetAsync("/signin-oidc?code=abc&state=" + Uri.EscapeDataString(q["state"]!));
        Assert.Equal(HttpStatusCode.Redirect, cb.StatusCode);
        Assert.Equal("Admin", (await Users.GetAsync("object-1"))!.Role);
        Assert.Equal(HttpStatusCode.OK, (await s.GetAsync("/admin/users")).StatusCode);

        // Without the cookie at /signin nobody is promoted.
        var other = _f.Anonymous();
        var start2 = await other.GetAsync("/signin");
        var q2 = System.Web.HttpUtility.ParseQueryString(start2.Headers.Location!.Query);
        _f.Oidc.Nonce = q2["nonce"]!;
        _f.Oidc.Oid = "object-9";
        await other.GetAsync("/signin-oidc?code=abc&state=" + Uri.EscapeDataString(q2["state"]!));
        Assert.Equal("Viewer", (await Users.GetAsync("object-9"))!.Role);
        _f.Oidc.Oid = "object-1";
    }

    [Fact]
    public async Task A_role_change_by_an_Admin_applies_on_the_next_request_and_to_the_persons_token()
    {
        var boss = await AdminAsync();
        var viewer = _f.AsNamed("vera@example.test", Roles.Viewer);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/admin/audit")).StatusCode);
        var token = await McpKit.MakeTokenAsync(_f, "vera@example.test", [Roles.Viewer]);

        var r = await boss.PostWithTokenAsync("/admin/users?handler=Role", [new("oid", "vera@example.test"), new("role", "Admin")], "/admin/users");
        Assert.Equal(HttpStatusCode.Redirect, r.StatusCode);
        Assert.Contains("msg=role-changed", r.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync("/admin/audit")).StatusCode); // same cookie, new role, no waiting
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(), a => a.Action == "user-role" && a.Detail == "user: vera@example.test, role: Admin");

        // The token keeps its snapshot column but the owner's current role decides. Taking the role away (no access) shows it.
        Assert.Equal(HttpStatusCode.OK, await McpStatus(token));
        await Users.SeedAsync("vera@example.test", "vera@example.test", "");
        Assert.Equal(HttpStatusCode.Forbidden, await McpStatus(token));
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/")).StatusCode);
        await Users.SeedAsync("vera@example.test", "vera@example.test", Roles.Reviewer);
        Assert.Equal(HttpStatusCode.OK, await McpStatus(token));
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync("/")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync("/admin/audit")).StatusCode);
    }

    private async Task<HttpStatusCode> McpStatus(string token)
    {
        using var c = McpKit.Http(_f, token);
        return (await c.SendAsync(McpKit.Initialize())).StatusCode;
    }

    [Fact]
    public async Task Disabling_a_person_stops_their_cookie_and_their_tokens_and_enabling_brings_them_back()
    {
        var boss = await AdminAsync();
        var vera = _f.AsNamed("vera@example.test", Roles.Reviewer);
        var token = await McpKit.MakeTokenAsync(_f, "vera@example.test", [Roles.Reviewer]);
        Assert.Equal(HttpStatusCode.OK, (await vera.GetAsync("/")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, await McpStatus(token));

        var r = await boss.PostWithTokenAsync("/admin/users?handler=Disable", [new("oid", "vera@example.test"), new("disabled", "true")], "/admin/users");
        Assert.Contains("msg=user-disabled", r.Headers.Location!.OriginalString);
        var after = await vera.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode); // signed out: sent to sign in
        Assert.False(vera.Cookies.ContainsKey("__Host-prscan"));
        Assert.Equal(HttpStatusCode.Unauthorized, await McpStatus(token));
        Assert.Contains(await _f.Get<AuditStore>().ListAsync(), a => a.Action == "user-disable" && a.Detail == "user: vera@example.test");

        await boss.PostWithTokenAsync("/admin/users?handler=Disable", [new("oid", "vera@example.test"), new("disabled", "false")], "/admin/users");
        Assert.Equal(HttpStatusCode.OK, await McpStatus(token));
        Assert.Equal(HttpStatusCode.OK, (await _f.AsNamed("vera@example.test", Roles.Reviewer).GetAsync("/")).StatusCode);
    }

    [Fact]
    public async Task A_cookie_of_a_person_without_a_row_is_rejected()
    {
        var s = _f.AsNamed("ghost@example.test", Roles.Admin);
        await using (var c = await _f.Get<Db>().OpenAsync())
            await Sql.ExecAsync(c, "DELETE FROM users WHERE oid='ghost@example.test'");
        Users.Invalidate("ghost@example.test");
        Assert.Equal(HttpStatusCode.Redirect, (await s.GetAsync("/")).StatusCode);
    }

    [Fact]
    public async Task The_last_enabled_Admin_cannot_be_demoted_or_disabled_but_another_Admin_can()
    {
        await Users.SeedAsync("only", "only@example.test", Roles.Admin);
        var only = _f.AsNamed("only", Roles.Admin);
        Assert.Contains("msg=last-admin", (await only.PostWithTokenAsync("/admin/users?handler=Role", [new("oid", "only"), new("role", "Viewer")], "/admin/users")).Headers.Location!.OriginalString);
        Assert.Contains("msg=last-admin", (await only.PostWithTokenAsync("/admin/users?handler=Disable", [new("oid", "only"), new("disabled", "true")], "/admin/users")).Headers.Location!.OriginalString);
        var row = (await Users.GetAsync("only"))!;
        Assert.Equal((Roles.Admin, false), (row.Role, row.Disabled));

        await Users.SeedAsync("second", "second@example.test", Roles.Admin);
        Assert.Contains("msg=role-changed", (await only.PostWithTokenAsync("/admin/users?handler=Role", [new("oid", "only"), new("role", "Viewer")], "/admin/users")).Headers.Location!.OriginalString);
        // Now "second" is the last one, and a disabled Admin does not count as one.
        Assert.Equal(UserChange.LastAdmin, await Users.SetRoleAsync("second", "Reviewer"));
        Assert.Equal(UserChange.LastAdmin, await Users.SetDisabledAsync("second", true));
        Assert.Equal(UserChange.InvalidRole, await Users.SetRoleAsync("second", "Superuser"));
        Assert.Equal(UserChange.NotFound, await Users.SetRoleAsync("nobody", "Viewer"));
        Assert.Equal(UserChange.NotFound, await Users.SetDisabledAsync("nobody", true));
    }

    [Fact]
    public async Task The_users_page_lists_people_and_only_Admins_can_change_anything()
    {
        await Users.SeedAsync("someone", "<b>someone</b>@example.test", Roles.Viewer);
        var page = (await (await AdminAsync()).GetBodyAsync("/admin/users")).Body;
        Assert.Contains("someone", page);
        Assert.DoesNotContain("<b>someone</b>", page);
        foreach (var role in new[] { Roles.Viewer, Roles.Reviewer })
        {
            var s = _f.As(role);
            Assert.Equal(HttpStatusCode.Forbidden, (await s.GetAsync("/admin/users")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await s.PostWithTokenAsync("/admin/users?handler=Role", [new("oid", "someone"), new("role", "Admin")])).StatusCode);
        }
        Assert.Equal(Roles.Viewer, (await Users.GetAsync("someone"))!.Role);
    }

    [Fact]
    public async Task Saving_settings_keeps_a_blank_secret_removes_a_removed_providers_keys_and_generates_the_hook_password()
    {
        var admin = _f.AsNamed("admin.settings@example.test", Roles.Admin);
        var store = _f.Get<SettingsStore>();
        const string Page = "/admin/settings";

        // Entra: the secret is write-only; a blank field keeps it.
        var r1 = await admin.PostWithTokenAsync(Page + "?handler=Entra", [new("Entra.TenantId", FakeOidc.TenantId), new("Entra.ClientId", FakeOidc.ClientId), new("Entra.ClientSecret", "first-secret-value")], Page);
        Assert.DoesNotContain("first-secret-value", await r1.Content.ReadAsStringAsync());
        Assert.Equal("first-secret-value", store.Read()["PrScan:Entra:ClientSecret"]);
        // A blank field keeps the secret only while tenant and client ID are unchanged (the check against Microsoft needs a secret that belongs to them).
        var same = await admin.PostWithTokenAsync(Page + "?handler=Entra", [new("Entra.TenantId", FakeOidc.TenantId), new("Entra.ClientId", FakeOidc.ClientId), new("Entra.ClientSecret", "")], Page);
        Assert.Contains("Nothing changed.", await same.Content.ReadAsStringAsync());
        var refused = await admin.PostWithTokenAsync(Page + "?handler=Entra", [new("Entra.TenantId", FakeOidc.TenantId), new("Entra.ClientId", "33333333-cccc-4ccc-8ccc-333333333333"), new("Entra.ClientSecret", "")], Page);
        Assert.Contains("type the secret again", await refused.Content.ReadAsStringAsync());
        Assert.Equal(FakeOidc.ClientId, store.Read()["PrScan:Entra:ClientId"]);
        var r2 = await admin.PostWithTokenAsync(Page + "?handler=Entra", [new("Entra.TenantId", FakeOidc.TenantId), new("Entra.ClientId", "33333333-cccc-4ccc-8ccc-333333333333"), new("Entra.ClientSecret", "second-secret-value")], Page);
        Assert.Equal(HttpStatusCode.OK, r2.StatusCode);
        Assert.Equal("second-secret-value", store.Read()["PrScan:Entra:ClientSecret"]);
        Assert.Equal("33333333-cccc-4ccc-8ccc-333333333333", store.Read()["PrScan:Entra:ClientId"]);
        Assert.Equal(2, _f.Restarter.Count);

        // Providers: add two, then remove one; its keys leave the file and the other one keeps its key when the field is blank.
        Task<HttpResponseMessage> Providers(params (string Name, string Key, bool Remove)[] rows)
        {
            List<KeyValuePair<string, string>> form = [new("Ai.DefaultProvider", rows[0].Name)];
            for (var i = 0; i < rows.Length; i++)
            {
                form.Add(new($"Ai.Providers[{i}].Name", rows[i].Name));
                form.Add(new($"Ai.Providers[{i}].Type", "OpenAI"));
                form.Add(new($"Ai.Providers[{i}].BaseUrl", "https://llm.example/v1"));
                form.Add(new($"Ai.Providers[{i}].ApiKey", rows[i].Key));
                form.Add(new($"Ai.Providers[{i}].Model", "m-" + rows[i].Name));
                if (rows[i].Remove) form.Add(new($"Ai.Providers[{i}].Remove", "true"));
            }
            return admin.PostWithTokenAsync(Page + "?handler=Ai", form, Page);
        }
        await Providers(("alpha", "alpha-key", false), ("beta", "beta-key", false));
        var d = store.Read();
        Assert.Equal("beta-key", d["PrScan:Providers:beta:ApiKey"]);
        Assert.Equal("alpha", d["PrScan:DefaultProvider"]);
        await Providers(("alpha", "", false), ("beta", "", true));
        d = store.Read();
        Assert.Equal("alpha-key", d["PrScan:Providers:alpha:ApiKey"]); // blank kept it
        Assert.DoesNotContain(d.Keys, k => k.StartsWith("PrScan:Providers:beta:", StringComparison.Ordinal));
        Assert.Contains("PrScan:Entra:TenantId", d.Keys); // other sections survive the rewrite
        var audit = await _f.Get<AuditStore>().ListAsync();
        Assert.DoesNotContain(audit, a => a.Detail.Contains("alpha-key", StringComparison.Ordinal) || a.Detail.Contains("first-secret-value", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Action == "settings-change" && a.Detail.Contains("PrScan:Providers:beta:ApiKey", StringComparison.Ordinal));

        // A base URL that does not end in /v1 is refused.
        var bad = await admin.PostWithTokenAsync(Page + "?handler=Ai", [new("Ai.Providers[0].Name", "gamma"), new("Ai.Providers[0].Type", "OpenAI"), new("Ai.Providers[0].BaseUrl", "https://llm.example/api"), new("Ai.Providers[0].Model", "m")], Page);
        Assert.Contains("must end with /v1", await bad.Content.ReadAsStringAsync());
        Assert.DoesNotContain(store.Read().Keys, k => k.Contains("gamma", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_empty_hook_password_is_generated_shown_once_and_kept_on_later_saves()
    {
        await using var f = await PagesFixture.CreateAsync(extraConfig: new() { ["PrScan:Ado:HookPassword"] = "", ["PrScan:Ado:HookUser"] = "", ["PrScan:Ado:Pat"] = "" });
        var admin = f.AsNamed("admin.ado@example.test", Roles.Admin);
        var store = f.Get<SettingsStore>();
        const string Page = "/setup/ado";
        var before = f.Restarter.Count;
        var ado = await admin.PostWithTokenAsync(Page + "?handler=Ado", [new("Ado.CollectionUrl", "https://ado.example/tfs/C"), new("Ado.Pat", "the-pat-value"), new("Ado.HookUser", ""), new("Ado.HookPassword", "")], Page);
        var body = await ado.Content.ReadAsStringAsync();
        var d = store.Read();
        var generated = d["PrScan:Ado:HookPassword"];
        Assert.Equal(32, generated.Length);
        Assert.Contains(generated, body);
        Assert.DoesNotContain("the-pat-value", body);
        Assert.Equal("prscan-hook", d["PrScan:Ado:HookUser"]);
        Assert.Equal(before + 1, f.Restarter.Count);
        Assert.DoesNotContain(generated, (await admin.GetBodyAsync(Page)).Body); // never shown again
        await admin.PostWithTokenAsync(Page + "?handler=Ado", [new("Ado.CollectionUrl", "https://ado.example/tfs/C/"), new("Ado.Pat", ""), new("Ado.HookUser", "prscan-hook2"), new("Ado.HookPassword", "")], Page);
        d = store.Read();
        Assert.Equal("the-pat-value", d["PrScan:Ado:Pat"]); // blank keeps it while the address is the one it was entered for
        Assert.Equal(generated, d["PrScan:Ado:HookPassword"]);
        Assert.Equal("prscan-hook2", d["PrScan:Ado:HookUser"]);

        // A new address with a blank token is refused: the stored token is never sent to a host it was not entered for.
        var moved = await admin.PostWithTokenAsync(Page + "?handler=Ado", [new("Ado.CollectionUrl", "https://elsewhere.example/tfs/D"), new("Ado.Pat", ""), new("Ado.HookUser", "prscan-hook2"), new("Ado.HookPassword", "")], Page);
        Assert.Contains("type the token again", await moved.Content.ReadAsStringAsync());
        Assert.Equal("https://ado.example/tfs/C/", store.Read()["PrScan:Ado:CollectionUrl"]);

        // Nothing changed: no restart.
        var n = f.Restarter.Count;
        await admin.PostWithTokenAsync(Page + "?handler=Ado", [new("Ado.CollectionUrl", "https://ado.example/tfs/C/"), new("Ado.Pat", ""), new("Ado.HookUser", "prscan-hook2"), new("Ado.HookPassword", "")], Page);
        Assert.Equal(n, f.Restarter.Count);
    }

    [Fact]
    public async Task No_AI_removes_every_provider_key_and_the_default()
    {
        var admin = _f.AsNamed("admin.noai@example.test", Roles.Admin);
        var store = _f.Get<SettingsStore>();
        await admin.PostWithTokenAsync("/setup/ai?handler=Ai", [new("Ai.DefaultProvider", "alpha"), new("Ai.Providers[0].Name", "alpha"), new("Ai.Providers[0].Type", "Foundry"),
            new("Ai.Providers[0].Resource", "myres"), new("Ai.Providers[0].ApiKey", "k"), new("Ai.Providers[0].ModelNames", "gpt-a, gpt-b")], "/setup/ai");
        Assert.Equal("gpt-a", store.Read()["PrScan:Providers:alpha:Model"]);
        Assert.Equal("myres", store.Read()["PrScan:Providers:alpha:Resource"]);
        await admin.PostWithTokenAsync("/setup/ai?handler=Ai", [new("Ai.NoAi", "true")], "/setup/ai");
        Assert.DoesNotContain(store.Read().Keys, k => k.Contains("Providers", StringComparison.Ordinal) || k.Contains("DefaultProvider", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_new_provider_needs_its_key_typed_again_after_a_test_connection_and_a_changed_address_never_reuses_a_stored_key()
    {
        var admin = _f.AsNamed("admin.keys@example.test", Roles.Admin);
        var store = _f.Get<SettingsStore>();
        List<KeyValuePair<string, string>> Row(string url, string key) =>
            [new("Ai.DefaultProvider", "strata"), new("Ai.Providers[0].Name", "strata"), new("Ai.Providers[0].Type", "OpenAI"), new("Ai.Providers[0].BaseUrl", url),
             new("Ai.Providers[0].ApiKey", key), new("Ai.Providers[0].Model", "m")];

        // Test connection with a key, then save with the field blank (the page never sends the key back): refused, nothing written.
        await admin.PostWithTokenAsync("/admin/settings?handler=TestProvider", [.. Row("https://llm.example/v1", "typed-key"), new("index", "0")], "/admin/settings");
        var blank = await admin.PostWithTokenAsync("/admin/settings?handler=Ai", Row("https://llm.example/v1", ""), "/admin/settings");
        Assert.Contains("type the API key", await blank.Content.ReadAsStringAsync());
        Assert.DoesNotContain(store.Read().Keys, k => k.Contains("strata", StringComparison.Ordinal));
        var before = _f.Restarter.Count;

        await admin.PostWithTokenAsync("/admin/settings?handler=Ai", Row("https://llm.example/v1", "typed-key"), "/admin/settings");
        Assert.Equal("typed-key", store.Read()["PrScan:Providers:strata:ApiKey"]);
        Assert.Equal(before + 1, _f.Restarter.Count);

        // Same address: blank keeps it. Another address: the stored key is not reused, for a save or for a probe.
        await admin.PostWithTokenAsync("/admin/settings?handler=Ai", Row("https://llm.example/v1/", ""), "/admin/settings");
        Assert.Equal("typed-key", store.Read()["PrScan:Providers:strata:ApiKey"]);
        var moved = await admin.PostWithTokenAsync("/admin/settings?handler=Ai", Row("https://evil.example/v1", ""), "/admin/settings");
        Assert.Contains("type the API key", await moved.Content.ReadAsStringAsync());
        Assert.Equal("https://llm.example/v1/", store.Read()["PrScan:Providers:strata:BaseUrl"]); // the refused save wrote nothing
        await admin.PostWithTokenAsync("/admin/settings?handler=TestProvider", [.. Row("https://evil.example/v1", ""), new("index", "0")], "/admin/settings");
        Assert.Equal("", _f.Probes.LastProvider!.ApiKey);
        await admin.PostWithTokenAsync("/admin/settings?handler=TestProvider", [.. Row("https://llm.example/v1", ""), new("index", "0")], "/admin/settings");
        Assert.Equal("typed-key", _f.Probes.LastProvider!.ApiKey);
    }
}
