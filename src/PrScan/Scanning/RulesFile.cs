using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using PrScan.Git;
using PrScan.Scanners;

namespace PrScan.Scanning;

/// <summary>The outcome of reading a repository's rules file: rules, or a message. Never an exception.</summary>
public sealed record RulesParse(RulesFile? Rules, string? Error)
{
    public static RulesParse Ok(RulesFile r) => new(r, null);
    public static RulesParse Fail(string message) => new(null, message);
}

/// <summary>
/// The per-repository rules file (<c>.prscan/rules.json</c>), always read from the target branch commit, never from the pull
/// request. It can only narrow or re-rate what PrScan reports; secrets detection ignores disabling and lowering.
/// </summary>
public sealed class RulesFile
{
    public const string Path = ".prscan/rules.json";
    public const int MaxBytes = 64 * 1024;
    public const int MaxAiInstructionBytes = 4 * 1024;
    public const int MaxEntries = 200;
    private const int MaxGlobChars = 200, MaxRuleIdChars = 100;

    private static readonly Regex RuleIdShape = new("^[A-Za-z0-9._:-]+$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    public IReadOnlyList<string> IgnorePaths { get; init; } = [];
    public IReadOnlySet<string> DisabledRules { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    public IReadOnlyDictionary<string, string> Severity { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    public string? AiInstructions { get; init; }

    /// <summary>The parts that change what a model-reviewed file result means; stored in the scan's config hash.</summary>
    public string Fingerprint()
    {
        var text = string.Join('\0', IgnorePaths) + "\u0001" + AiInstructions;
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Secrets findings can be neither disabled nor lowered by the file.</summary>
    public static bool IsProtected(string source, string ruleId) =>
        source == SecretsScanner.ScannerId || ruleId.StartsWith("secret", StringComparison.OrdinalIgnoreCase);

    /// <summary>Drops disabled rules and applies severity overrides to the findings of one scanner.</summary>
    public List<ScannerFinding> Apply(string source, IEnumerable<ScannerFinding> found)
    {
        List<ScannerFinding> result = [];
        foreach (var f in found)
        {
            var guarded = IsProtected(source, f.RuleId);
            if (!guarded && DisabledRules.Contains(f.RuleId)) continue;
            if (Severity.TryGetValue(f.RuleId, out var sev) && !(guarded && Severities.Rank(sev) < Severities.Rank(f.Severity)))
                result.Add(f with { Severity = sev });
            else result.Add(f);
        }
        return result;
    }

    // ---- parsing ----

    public static RulesParse Parse(byte[] bytes)
    {
        try { return ParseCore(bytes); }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or ArgumentException)
        {
            return RulesParse.Fail("the file is not valid JSON");
        }
    }

    private static RulesParse ParseCore(byte[] bytes)
    {
        if (bytes.Length > MaxBytes) return RulesParse.Fail($"the file is larger than {MaxBytes / 1024} KB");
        var start = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF ? 3 : 0;
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(bytes.AsMemory(start), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true, MaxDepth = 16 });
        }
        catch (JsonException e)
        {
            return RulesParse.Fail(e.LineNumber is { } n ? $"the file is not valid JSON (line {n + 1})" : "the file is not valid JSON");
        }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return RulesParse.Fail("the file must hold one JSON object");
            List<string> ignore = [];
            HashSet<string> disabled = new(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> severity = new(StringComparer.OrdinalIgnoreCase);
            string? ai = null;

            foreach (var p in doc.RootElement.EnumerateObject())
            {
                string? err = null;
                if (Same(p, "ignorePaths")) err = Strings(p, "ignorePaths", g => Glob(g), ignore);
                else if (Same(p, "disabledRules")) err = Strings(p, "disabledRules", RuleId, disabled);
                else if (Same(p, "severity")) err = ReadSeverity(p, severity);
                else if (Same(p, "aiInstructions")) err = Instructions(p, out ai);
                if (err is not null) return RulesParse.Fail(err);
            }
            return RulesParse.Ok(new RulesFile { IgnorePaths = ignore, DisabledRules = disabled, Severity = severity, AiInstructions = ai });
        }
    }

    private static bool Same(JsonProperty p, string name) => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase);

    private static string? Strings(JsonProperty p, string field, Func<string, string?> check, ICollection<string> into)
    {
        if (p.Value.ValueKind != JsonValueKind.Array) return $"{field} must be a list of strings";
        if (p.Value.GetArrayLength() > MaxEntries) return $"{field} has more than {MaxEntries} entries";
        foreach (var e in p.Value.EnumerateArray())
        {
            if (e.ValueKind != JsonValueKind.String) return $"{field} must be a list of strings";
            var s = e.GetString()!.Trim();
            if (check(s) is { } why) return $"{field}: {why}";
            if (!into.Contains(s)) into.Add(s);
        }
        return null;
    }

    private static string? Glob(string g)
    {
        var shown = Shown(g);
        if (g.Length == 0) return "a pattern is empty";
        if (g.Length > MaxGlobChars) return $"the pattern '{shown}' is longer than {MaxGlobChars} characters";
        if (g.Any(char.IsControl) || g.Contains('\\')) return $"the pattern '{shown}' has a control character or a backslash";
        if (g.StartsWith('/') || g.StartsWith('!')) return $"the pattern '{shown}' must be relative and not start with ! (use / between folders)";
        if (g.IndexOfAny(['[', ']', '{', '}']) >= 0) return $"the pattern '{shown}' uses a character class or braces, which are not supported (use * ** ?)";
        if (g.Split('/').Contains("..")) return $"the pattern '{shown}' must not contain ..";
        return null;
    }

    private static string? RuleId(string id)
    {
        if (id.Length == 0 || id.Length > MaxRuleIdChars || !RuleIdShape.IsMatch(id)) return $"'{Shown(id)}' is not a valid rule id (letters, digits and . _ : - only)";
        return null;
    }

    private static string? ReadSeverity(JsonProperty p, Dictionary<string, string> into)
    {
        if (p.Value.ValueKind != JsonValueKind.Object) return "severity must be an object of rule id to severity";
        var n = 0;
        foreach (var e in p.Value.EnumerateObject())
        {
            if (++n > MaxEntries) return $"severity has more than {MaxEntries} entries";
            if (RuleId(e.Name) is { } why) return "severity: " + why;
            var v = e.Value.ValueKind == JsonValueKind.String ? e.Value.GetString()!.Trim().ToLowerInvariant() : "";
            if (!Severities.All.Contains(v)) return $"severity of '{Shown(e.Name)}' must be one of critical, high, medium, low";
            into[e.Name] = v;
        }
        return null;
    }

    private static string? Instructions(JsonProperty p, out string? text)
    {
        text = null;
        if (p.Value.ValueKind == JsonValueKind.Null) return null;
        if (p.Value.ValueKind != JsonValueKind.String) return "aiInstructions must be a string";
        var s = p.Value.GetString()!.ReplaceLineEndings("\n");
        if (Encoding.UTF8.GetByteCount(s) > MaxAiInstructionBytes) return $"aiInstructions is longer than {MaxAiInstructionBytes / 1024} KB";
        s = new string([.. s.Where(c => c is '\n' or '\t' || !char.IsControl(c))]).Trim();
        text = s.Length == 0 ? null : s;
        return null;
    }

    private static string Shown(string s)
    {
        var t = new string([.. s.Select(c => char.IsControl(c) ? '?' : c)]);
        return t.Length <= 60 ? t : t[..60] + "...";
    }

    // ---- loading ----

    /// <summary>Reads the file at the target commit. Missing file is the normal case and gives no rules and no error.</summary>
    public static async Task<RulesParse?> LoadAsync(GitService git, string repoId, string targetSha, CancellationToken ct)
    {
        var blob = await git.ReadBlobAsync(repoId, targetSha, Path, MaxBytes, ct);
        if (blob.Truncated) return RulesParse.Fail($"the file is larger than {MaxBytes / 1024} KB");
        if (!blob.Ok) return null;
        return Parse(blob.Bytes);
    }
}

/// <summary>What the scan knows about the rules file, kept as tagged lines in the scan's warning column (no migration needed).</summary>
public static class RulesStatus
{
    public const string StatusTag = "@rules:", InfoTag = "@info:";

    public static string Applied(string targetSha) => StatusTag + "applied (target commit " + targetSha[..Math.Min(8, targetSha.Length)] + ")";
    public const string None = StatusTag + "none";
    public static string Invalid(string message) => StatusTag + "invalid: " + message;

    public const string ChangedInPr = InfoTag + "the rules file (.prscan/rules.json) changes in this pull request; it takes effect after the pull request is merged.";

    public static string InvalidWarning(string message) =>
        $"The rules file .prscan/rules.json on the target branch is invalid ({message}); this scan ran without it.";
}
