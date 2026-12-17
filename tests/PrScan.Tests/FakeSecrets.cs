namespace PrScan.Tests;

/// <summary>
/// Test secrets are built from pieces at run time, so this repository holds no token-like literal. Values use only letters, digits,
/// '_' and '-' where a test checks request bodies: JSON escapes characters like '+' and a leak would otherwise go unseen.
/// </summary>
public static class FakeSecrets
{
    public static string Join(params string[] parts) => string.Concat(parts);

    public static readonly string GitHub = Join("gh", "p_", "Q7rT2xK9mB4vL8nD3sF6hJ1cW5yZ0aE2uG7q");
    public static readonly string GitHub2 = Join("gh", "p_", "Z3xC7vB1nM5qW9eR2tY6uI0oP4aS8dF1gH5j");
    public static readonly string AwsKey = Join("AK", "IA", "Q7ZRXMTD4NWBK3LP");
    public static readonly string AwsSecret = Join("wJalrX", "UtnFEMI", "K7MDENG", "bPxRfi", "CYQ7rT2xK9m").PadRight(40, 'q')[..40];
    public static readonly string Slack = Join("xo", "xb-", "2468013579-8642097531-aBcDeFgHiJkLmNoPqRsTuVwX");
    public static readonly string Google = Join("AI", "za", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q");
    public static readonly string Anthropic = Join("sk", "-ant-", "api03-", "Zr8Wq3Lm6Tn1Vb9Xc4Yd7Ke2Hf5Jg0Ps");
    public static readonly string OpenAi = Join("sk", "-proj-", "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5hJ7kL9");
    public static readonly string Npm = Join("npm", "_", "Ab3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5");
    public static readonly string NuGet = Join("oy", "2", string.Concat(Enumerable.Repeat("k3m9q2x7v", 5))[..43]);
    public static readonly string GitLab = Join("gl", "pat-", "Xq7Lm3Nb9Vc2Zk5Wr8Ty");
    public static readonly string Jwt = Join("ey", "Jhb", "GciOiJIUzI1NiJ9.", "ey", "JzdWIiOiIxMjM0NTY3ODkwIn0.", "dBjftJeZ4CVPmB92K27uhbUJU1p1r");
    public static readonly string StorageKey = string.Concat(Enumerable.Repeat("Kf3Lm9Qr7Zx2Vb5T", 6))[..86] + "==";
    public static readonly string AdClientSecret = Join("Rt5", "8Q~", "Hn3Vd9Lx2Kc7Zb4Wm6Qf1Jy8Tp5Gs0Ra");
    public static readonly string SasSig = "Xq7Lm3Nb9Vc2Zk5Wr8Ty4Hd6Jf1Ps0Ga3Be5Cu7Dw9";
    public static readonly string DbPassword = Join("Zq7", "Lm3", "Nb9", "vC2k", "X8");
    public static readonly string UrlPassword = Join("Zq7Lm3Nb9", "Vc2Zk5W");
    public static readonly string AssignedSecret = Join("Zq7Lm3Nb9Vc", "2Zk5WrTy4Hd");

    /// <summary>One line per known format, with the rule id the scanner must report.</summary>
    public static IEnumerable<(string Rule, string Line)> Lines() =>
    [
        ("aws-access-key", $"aws_key_id = \"{AwsKey}\""),
        ("aws-secret-key", $"aws_secret_access_key = \"{AwsSecret}\""),
        ("azure-storage-key", $"DefaultEndpointsProtocol=https;AccountName=acct;AccountKey={StorageKey};EndpointSuffix=core.windows.net"),
        ("azure-sas-token", $"https://acct.blob.core.windows.net/c/b?sv=2022-11-02&ss=b&sp=r&se=2030-01-01T00:00:00Z&sig={SasSig}"),
        ("azure-ad-client-secret", $"client_secret: {AdClientSecret}"),
        ("github-token", $"const t = \"{GitHub}\";"),
        ("gitlab-token", $"GITLAB = {GitLab}"),
        ("slack-token", $"SLACK_BOT = \"{Slack}\""),
        ("google-api-key", $"const mapsKey = '{Google}';"),
        ("anthropic-key", $"export KEY={Anthropic}"),
        ("openai-key", $"client = OpenAI(api_key=\"{OpenAi}\")"),
        ("npm-token", $"//registry.npmjs.org/:_authToken={Npm}"),
        ("nuget-key", $"nuget push x.nupkg -ApiKey {NuGet}"),
        ("jwt", $"Authorization: Bearer {Jwt}"),
        ("connection-string-password", $"Server=db.internal;Database=app;User Id=svc;Password={DbPassword};"),
        ("url-password", $"var url = \"postgres://svc:{UrlPassword}@db.internal:5432/app\";"),
        ("secret-assignment", $"const apiKey = \"{AssignedSecret}\";"),
        ("secret-assignment", $"DB_PASSWORD={AssignedSecret}"),
        // Typed declarations, C# properties and string prefixes
        ("secret-assignment", $"const password: string = \"{AssignedSecret}\";"),
        ("secret-assignment", $"    public string Password {{ get; set; }} = \"{AssignedSecret}\";"),
        ("secret-assignment", $"    public static string ApiKey {{ get; }} = @\"{AssignedSecret}\";"),
        ("secret-assignment", $"string secret = $\"{AssignedSecret}\";"),
        ("secret-assignment", $"var token = \"\"\"{AssignedSecret}\"\"\";"),
        ("secret-assignment", $"password: str = r\"{AssignedSecret}\""),
        // XML: attributes in both orders, elements, settings with a value element
        ("secret-assignment", $"    <add key=\"DbPassword\" value=\"{AssignedSecret}\" />"),
        ("secret-assignment", $"    <add value=\"{AssignedSecret}\" key=\"DbPassword\" />"),
        ("secret-assignment", $"    <add key=\"ApiToken\" lazy=\"no\" value=\"{AssignedSecret}\" />"),
        ("secret-assignment", $"  <Password>{AssignedSecret}</Password>"),
        ("secret-assignment", $"  <ApiSecret type=\"plain\">{AssignedSecret}</ApiSecret>"),
        ("secret-assignment", $"  <setting name=\"ClientSecret\" serializeAs=\"String\"><value>{AssignedSecret}</value></setting>"),
        ("secret-assignment", $"  <connection Password=\"{AssignedSecret}\" />"),
    ];

    public static string PrivateKeyHeader => Join("-----BEGIN ", "RSA PRIVATE KEY-----");
    public static string PrivateKeyFooter => Join("-----END ", "RSA PRIVATE KEY-----");

    /// <summary>A line of base64 that looks like PEM key material (64 characters), different for each index.</summary>
    public static string KeyLine(int i)
    {
        const string alphabet = "Zq7Lm3Nb9Vc2Zk5WrTy4Hd6Jf1Ps0Ga3Be5Cu7Dw9Ex2Fy4Gz6Hb8Jc1Kd3Le5Mf7Ng9Ph";
        return (alphabet[(i * 7 % alphabet.Length)..] + alphabet)[..64];
    }

    public static string PrivateKeyBlock(int bodyLines = 4) =>
        string.Join("\n", new[] { PrivateKeyHeader }.Concat(Enumerable.Range(0, bodyLines).Select(KeyLine)).Append(PrivateKeyFooter));

    /// <summary>Lines that look like secrets but are not: placeholders and references.</summary>
    public static readonly string[] NotSecrets =
    [
        "password = \"changeme\"", "api_key = \"your-api-key-here\"", "token: \"<token>\"", "secret = \"${SECRET}\"", "pwd = \"#{Pwd}#\"",
        "password = \"%DB_PASSWORD%\"", "key = \"xxxxxxxxxxxxxxxx\"", "const secret = process.env.SECRET;", "password = Environment.GetEnvironmentVariable(\"X\")",
        "password = \"@Microsoft.KeyVault(SecretUri=https://v.vault.azure.net/secrets/x)\"", "password: ${DB_PASSWORD}", "Server=db;Database=app;Password={0};",
        "api_key = \"aaaaaaaaaaaaaaaaaaaa\"", "var u = \"postgres://user:password@localhost/db\";", "var u = \"postgres://user:${PW}@host/db\";",
        "aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "token = response.data.token", "const passwordField = \"passwordConfirmation1\";",
        "secret_name = \"my-database-secret-name\"", "    internalSecret: INTERNAL_TOKEN_VALUE,", "token = _next_page_Cursor", "await fetch(url, { method: 'POST', body: form, credentials: 'same-origin' });",
        "const password: string = process.env.DB_PASSWORD;", "    public string Password { get; set; } = \"\";", "    public string Password { get; set; } = \"changeme\";",
        "string password = $\"{prefix}-{suffix}\";", "<add key=\"DbPassword\" value=\"#{DbPassword}#\" />", "<add key=\"DbPasswordPolicy\" value=\"strong-passwords-only\" />",
        "<Password>${DB_PASSWORD}</Password>", "<Password></Password>", "<add key=\"ApiKeyHeader\" value=\"x-api-key-header\" />",
        "<add key=\"Mode\" value=\"production-mode\" />", "<setting name=\"Password\"><value>%DB_PASSWORD%</value></setting>", "if (token == null) return;", "Server=db;Database=app;Integrated Security=true;",
    ];
}
