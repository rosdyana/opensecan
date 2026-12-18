using System.Text.RegularExpressions;

namespace PrScan.Scanners;

/// <summary>One secret found in one line. <see cref="Value"/> lives in memory only: it is never stored, logged or shown.</summary>
public sealed record SecretHit(string RuleId, string Label, string Severity, int Start, int Length, string Value);

/// <summary>
/// The secret detectors shared by the secrets scanner and the redactor, so what is reported is exactly what never reaches a model.
/// Works on one line at a time. A secret in a comment is still a secret: nothing here looks at comments.
/// </summary>
public static class SecretDetectors
{
    private enum Kind { Known, Assignment, Unquoted, Connection, UrlPassword }

    private sealed record Detector(string Id, string Label, string Severity, Regex Regex, Kind Kind, string[]? Needles = null);

    public const string PrivateKeyId = "private-key", KeyMaterialId = "key-material";
    public const string PrivateKeyLabel = "a private key";

    private const string NameWords = "(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth[_-]?key)";

    private static Detector D(string id, string label, string severity, string pattern, Kind kind = Kind.Known, bool ignoreCase = false, params string[] needles) =>
        new(id, label, severity, Rx.Make(pattern, ignoreCase), kind, needles.Length == 0 ? null : needles);

    // Order matters: when two detectors find the same text, the earlier one wins.
    private static readonly Detector[] All =
    [
        D("aws-access-key", "an AWS access key id", "critical", @"\b(?<v>(?:AKIA|ASIA)[A-Z2-7]{16})\b", needles: ["AKIA", "ASIA"]),
        D("aws-secret-key", "an AWS secret access key", "critical", @"aws[\w.-]{0,30}secret[\w.-]{0,20}[""']?\s*[:=]\s*[""']?(?<v>[A-Za-z0-9/+]{40})", ignoreCase: true, needles: ["secret"]),
        D("azure-storage-key", "an Azure storage or service bus key", "critical", @"(?:AccountKey|SharedAccessKey)\s*=\s*(?<v>[A-Za-z0-9+/]{40,}={0,2})", ignoreCase: true, needles: ["AccountKey", "SharedAccessKey"]),
        D("azure-sas-token", "an Azure shared access signature", "high", @"[?&;](?:sv|sp|se|sr|spr|st|ss|srt)=[^\s""'<>]{0,300}?[&;]sig=(?<v>[A-Za-z0-9%+/=]{30,})", needles: ["sig="]),
        D("azure-ad-client-secret", "an Azure AD client secret", "critical", @"\b(?<v>[A-Za-z0-9_~.]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34})", needles: ["Q~"]),
        D("github-token", "a GitHub token", "high", @"\b(?<v>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{60,255})", needles: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"]),
        D("gitlab-token", "a GitLab token", "high", @"\b(?<v>glpat-[A-Za-z0-9_-]{20,})", needles: ["glpat-"]),
        D("slack-token", "a Slack token", "high", @"\b(?<v>xox[abposr]-[A-Za-z0-9-]{10,})", needles: ["xox"]),
        D("slack-webhook", "a Slack webhook URL", "high", @"(?<v>https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]{20,})", needles: ["hooks.slack.com"]),
        D("google-api-key", "a Google API key", "high", @"\b(?<v>AIza[0-9A-Za-z_-]{35})", needles: ["AIza"]),
        D("anthropic-key", "an Anthropic API key", "high", @"\b(?<v>sk-ant-[A-Za-z0-9_-]{20,})", needles: ["sk-ant-"]),
        D("openai-key", "an OpenAI API key", "high", @"\b(?<v>sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{40,})", needles: ["sk-"]),
        D("npm-token", "an npm token", "high", @"\b(?<v>npm_[A-Za-z0-9]{36})\b", needles: ["npm_"]),
        D("nuget-key", "a NuGet API key", "high", @"\b(?<v>oy2[a-z0-9]{43})\b", needles: ["oy2"]),
        // The third part is optional: a search result cut at 300 characters can end inside a token.
        D("prscan-token", "a PrScan access token", "high", @"\b(?<v>prscan_[A-Za-z0-9_-]{43})", needles: ["prscan_"]),
        D("jwt", "a JSON Web Token", "high", @"\b(?<v>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{5,})?)", needles: ["eyJ"]),
        D("azure-devops-pat", "an Azure DevOps personal access token", "high",
            @"(?:pat|personal[_ -]?access[_ -]?token|azure[_ -]?devops|vsts|accesstoken)\w{0,20}[""']?\s*[:=]\s*[""']?(?<v>[a-z2-7]{52})\b", ignoreCase: true, needles: ["pat", "token", "devops", "vsts"]),
        D("connection-string-password", "a password in a connection string", "high", @"(?:^|[;\s""'])(?:Password|Pwd)\s*=\s*(?<v>[^;""'\r\n]{3,200})", Kind.Connection, true,
            "Server=", "Data Source=", "Host=", "User Id=", "UserId=", "Uid=", "Initial Catalog=", "Database=", "Provider="),
        D("url-password", "a password inside a URL", "high", @"\b[A-Za-z][A-Za-z0-9+.-]{1,15}://[^\s:/@""'<>]{1,100}:(?<v>[^\s@/""'<>]{3,100})@[A-Za-z0-9.-]+", Kind.UrlPassword, needles: ["://"]),
        // name [: type] [{ get; set; }] = [prefix]"value": TypeScript and Python annotations, C# auto-properties, and the string prefixes of
        // C# (@ $ and raw """), Python (r f b u) and others.
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"\b(?<n>[A-Za-z0-9_.-]*" + NameWords + @"[A-Za-z0-9_.-]*)[""']?(?:\s*:\s*[A-Za-z_][\w.<>\[\]|?, ]{0,40})?(?:\s*\{[^{}=]{0,40}\})?\s*(?::=|=>|[:=])\s*(?:[@$]{1,2}|[rRbBfFuU]{1,2})?(?:""{3,}|[""'`])(?<v>[^""'`\r\n]{8,200})[""'`]", Kind.Assignment, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
        // XML and config files: <add key="DbPassword" value="..."/> and <add value="..." key="DbPassword"/>, <setting name="Password"><value>..</value>,
        // <Password>...</Password>. Any element or attribute name with a secret-like word counts.
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"\b(?:key|name)\s*=\s*[""'](?<n>[^""'<>]*" + NameWords + @"[^""'<>]*)[""'](?:\s+[\w:.-]+\s*=\s*[""'][^""'<>]*[""'])*?\s+value\s*=\s*[""'](?<v>[^""'<>]{8,200})[""']", Kind.Assignment, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"\bvalue\s*=\s*[""'](?<v>[^""'<>]{8,200})[""'](?:\s+[\w:.-]+\s*=\s*[""'][^""'<>]*[""'])*?\s+(?:key|name)\s*=\s*[""'](?<n>[^""'<>]*" + NameWords + @"[^""'<>]*)[""']", Kind.Assignment, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"\bname\s*=\s*[""'](?<n>[^""'<>]*" + NameWords + @"[^""'<>]*)[""'][^<>]*>\s*<value>\s*(?<v>[^<>]{8,200}?)\s*</value>", Kind.Assignment, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"<(?<n>[A-Za-z0-9_.:-]*" + NameWords + @"[A-Za-z0-9_.:-]*)(?:\s[^<>]*)?>\s*(?<v>[^<>\r\n]{8,200}?)\s*</[A-Za-z0-9_.:-]+\s*>", Kind.Assignment, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
        // A whole line of the form NAME=value or name: value, as in .env, .properties and YAML files. Never part of a code line.
        D("secret-assignment", "a hard-coded password or secret", "high",
            @"^\s*(?:export\s+|set\s+|-\s+)?(?<n>[A-Za-z0-9_.-]*" + NameWords + @"[A-Za-z0-9_.-]*)\s*[:=]\s*(?<v>[A-Za-z0-9/+_.=!@#$%^&*~-]{8,200})\s*[,;]?\s*$", Kind.Unquoted, true,
            "password", "passwd", "pwd", "secret", "token", "key", "credential"),
    ];

    public static readonly Regex BeginRx = Rx.Make(@"-----BEGIN [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----");
    public static readonly Regex EndRx = Rx.Make(@"-----END [A-Z0-9 ]{0,30}PRIVATE KEY(?: BLOCK)?-----");
    /// <summary>A line that can be part of the body of a PEM or OpenSSH key.</summary>
    public static readonly Regex KeyMaterialRx = Rx.Make(@"^(?:[A-Za-z0-9+/=]{16,}|(?:Proc-Type|DEK-Info):.*)\s*$");
    /// <summary>A line that is nothing but a long base64 string: key material even when the key's header is not in view.</summary>
    public static readonly Regex StandaloneBase64Rx = Rx.Make(@"^\s*[A-Za-z0-9+/]{40,200}={0,2}\s*$");
    private static readonly Regex HexOnlyRx = Rx.Make(@"^[0-9a-fA-F]+$");

    private static readonly Regex BadNameEnd = Rx.Make(
        @"(?:field|label|input|placeholder|text|type|url|uri|path|name|length|policy|regex|pattern|required|hint|message|error|id|expiry|expires|expiration|ttl|header|endpoint|min|max|file|provider|claim|scope|format|mode|enabled|keyname)$", ignoreCase: true);
    private static readonly Regex BadNameStart = Rx.Make(@"^(?:is|has|use|uses|enable|show|get|set|require|validate|max|min)[_A-Z]");
    private static readonly Regex DottedIdentifier = Rx.Make(@"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$");

    private static readonly string[] PlaceholderParts =
    [
        "changeme", "change_me", "change-me", "changeit", "your-", "your_", "your ", "yourpassword", "example", "sample", "dummy", "placeholder",
        "replaceme", "replace-me", "replace_me", "redacted", "xxxx", "****", "todo", "fixme", "insert", "not-a-real", "notarealsecret", "<", "${", "#{", "{{",
    ];
    private static readonly HashSet<string> ExactPlaceholders = new(StringComparer.OrdinalIgnoreCase)
        { "password", "passwd", "pass", "pwd", "secret", "token", "username", "user", "none", "null", "undefined", "empty", "required", "string", "default", "admin", "test", "testing",
          "same-origin", "include", "omit" }; // the last three: fetch(url, { credentials: "same-origin" })
    private static readonly string[] ReferenceStarts =
        ["$", "%", "{", "<", "@", "#{", "vault:", "keyvault", "secretref", "env:", "env[", "ref:", "secret:", "arn:", "projects/"];
    private static readonly string[] ReferenceParts =
        ["process.env", "os.environ", "getenv", "environment.get", "keyvault", "key_vault", "configuration[", "config.", "settings.", "secrets."];

    /// <summary>The finding hits of one line, ordered by position and never overlapping.</summary>
    public static List<SecretHit> Find(string line)
    {
        List<SecretHit> hits = [];
        if (line.Length < 8) return hits;
        foreach (var d in All)
        {
            if (d.Needles is not null && !ContainsAny(line, d.Needles)) continue;
            foreach (Match m in d.Regex.Matches(line))
            {
                var g = m.Groups["v"];
                if (!g.Success) continue;
                if (!IsReportable(d.Kind, g.Value, m.Groups["n"].Success ? m.Groups["n"].Value : null)) continue;
                if (hits.Any(h => g.Index < h.Start + h.Length && h.Start < g.Index + g.Length)) continue;
                hits.Add(new SecretHit(d.Id, d.Label, d.Severity, g.Index, g.Length, g.Value));
            }
        }
        hits.Sort((a, b) => a.Start.CompareTo(b.Start));
        return hits;
    }

    private static bool ContainsAny(string line, string[] needles)
    {
        foreach (var n in needles)
            if (line.Contains(n, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static bool IsReportable(Kind kind, string value, string? name)
    {
        if (IsPlaceholder(value) || IsReference(value)) return false;
        if (kind is Kind.Known) return true;
        if (kind is Kind.Connection or Kind.UrlPassword) return value.Trim().Length >= 3;

        // Assignments to secret-like names: the value must look random, not like a word, a path or a variable.
        if (name is not null && (BadNameEnd.IsMatch(name) || BadNameStart.IsMatch(name))) return false;
        if (value.Contains("://", StringComparison.Ordinal) || value.Contains(' ') || value.StartsWith('/') || value.StartsWith("./", StringComparison.Ordinal) || value.StartsWith('~')) return false;
        if (DottedIdentifier.IsMatch(value)) return false;
        var (lower, upper, digit, other) = (false, false, false, false);
        foreach (var c in value)
        {
            if (char.IsAsciiLetterLower(c)) lower = true;
            else if (char.IsAsciiLetterUpper(c)) upper = true;
            else if (char.IsAsciiDigit(c)) digit = true;
            else other = true;
        }
        var classes = (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (other ? 1 : 0);
        if (classes < 2 || Entropy(value) < 3.0) return false;
        // Without quotes, letters and underscores alone are the name of a variable (internalSecret: TOKEN_SECRET), not a value.
        if (kind == Kind.Unquoted && value.All(c => char.IsAsciiLetter(c) || c == '_')) return false;
        return true;
    }

    public static bool IsPlaceholder(string value)
    {
        var v = value.Trim();
        if (v.Length == 0 || v.Distinct().Count() == 1) return true;
        if (ExactPlaceholders.Contains(v)) return true;
        foreach (var p in PlaceholderParts)
            if (v.Contains(p, StringComparison.OrdinalIgnoreCase)) return true;
        // %VAR% style
        if (v.Length > 2 && v[0] == '%' && v[^1] == '%') return true;
        return false;
    }

    public static bool IsReference(string value)
    {
        var v = value.Trim();
        foreach (var p in ReferenceStarts)
            if (v.StartsWith(p, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var p in ReferenceParts)
            if (v.Contains(p, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    public static double Entropy(string s)
    {
        if (s.Length == 0) return 0;
        Dictionary<char, int> counts = [];
        foreach (var c in s) counts[c] = counts.GetValueOrDefault(c) + 1;
        var h = 0.0;
        foreach (var n in counts.Values)
        {
            var p = (double)n / s.Length;
            h -= p * Math.Log2(p);
        }
        return h;
    }

    /// <summary>Detectors that judge by a name or a place, not by the format of a real product's key.</summary>
    public static bool IsGeneric(string ruleId) => ruleId is "secret-assignment" or "url-password" or "connection-string-password";

    private static readonly Regex LocalHostRx = Rx.Make(
        @"(?:@|(?:server|host|data source|address)\s*=\s*(?:tcp:)?)(?:localhost|127\.0\.0\.1|\[::1\]|\(localdb\))(?:[^A-Za-z0-9.-]|$)", ignoreCase: true);
    private static readonly Regex TestPathRx = Rx.Make(
        @"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|e2e|fixtures?|testdata|examples?|samples?|demo)/|(?:^|/)[^/]*(?:\.(?:test|spec)\.[^/]+|\.(?:example|sample|template)|_test\.py)$|(?:^|/)(?:test_[^/]*\.py|conftest\.py)$|(?:^|/)[^/]+\.Tests?/", ignoreCase: true);

    /// <summary>A password for a database on the same machine, or one in test, example or demo files: worth a look, rarely a real leak.</summary>
    public static bool IsLocalOrTest(string path, string line) => TestPathRx.IsMatch(path) || LocalHostRx.IsMatch(line);

    public static bool IsHexOnly(string s) => HexOnlyRx.IsMatch(s);
}
